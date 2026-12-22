package ru.netpanel.core

import java.util.BitSet

/** Снимок статистики. Проценты — от 0 до 100; `window*` — за последнюю минуту (или сколько накопилось). */
data class LossStats(
    val sent: Long = 0,
    val received: Long = 0,
    /** Пакеты без ответа дольше таймаута (всего). */
    val lostTotal: Long = 0,
    /** Потеряно на пути «телефон → дом» (до сервера не дошло). */
    val lostUp: Long = 0,
    /** Потеряно на пути «дом → телефон» (сервер ответил, ответ не дошёл). */
    val lostDown: Long = 0,
    /** Потеряно, но направление ещё не известно: определится, когда придёт следующий ответ. */
    val lostUnknown: Long = 0,
    val lossPct: Double = 0.0,
    val upPct: Double = 0.0,
    val downPct: Double = 0.0,
    val windowLossPct: Double = 0.0,
    val windowUpPct: Double = 0.0,
    val windowDownPct: Double = 0.0,
    val windowSeconds: Double = 0.0,
    val rttMinMs: Double = 0.0,
    val rttAvgMs: Double = 0.0,
    val rttP95Ms: Double = 0.0,
    val rttMaxMs: Double = 0.0,
    val jitterMs: Double = 0.0,
    /** Сколько миллисекунд нет ответов; -1 — ответов ещё не было. */
    val silenceMs: Long = -1,
)

/**
 * Считает потери по ответам эхо-сервиса. Потоконебезопасен (вызывающий синхронизирует сам), время передаётся снаружи.
 *
 * Идея. Сервер в каждом ответе сообщает, сколько разных пакетов сессии он получил (count).
 *  - вверх (к дому) потеряно: (номер последнего ответившего пакета + 1) − count;
 *  - вниз (от дома) потеряно: count − сколько ответов дошло до нас.
 * Если ответов нет совсем, направление неизвестно: такие пакеты идут в «неопределённые» и распределяются по приходу ответа.
 */
class LossTracker(
    private val windowMs: Long = 60_000,
    private val timeoutMs: Long = 1_500,
) {
    private class Sample(val t: Long, val expired: Long, val lost: Long, val up: Long, val upBase: Long, val down: Long, val downBase: Long)
    private class Rtt(val t: Long, val ms: Double)

    // ---- итоги закрытых сессий ----
    private var baseSent = 0L
    private var baseRecv = 0L
    private var baseExpired = 0L
    private var baseGotExpired = 0L
    private var baseUp = 0L
    private var baseDown = 0L
    private var baseUpRef = 0L      // сколько пакетов «проверено» по ответам (для процента вверх)
    private var baseServerCount = 0L

    // ---- текущая сессия ----
    private var nextSeq = 0
    private var expiredPtr = 0
    private var gotExpired = 0L
    private var recv = 0L
    private val got = BitSet()
    private val pending = ArrayDeque<Long>()     // время отправки пакетов с номерами expiredPtr..nextSeq-1
    private var maxReplySeq = -1
    private var countAtMaxSeq = 0L
    private var maxCount = 0L
    private var lastReplyAt = -1L

    private val samples = ArrayDeque<Sample>()
    private val rtts = ArrayDeque<Rtt>()
    private var rttMin = Double.MAX_VALUE
    private var rttSum = 0.0
    private var rttCount = 0L

    val sessionPackets: Int get() = nextSeq

    fun onSent(seq: Int, now: Long) {
        require(seq == nextSeq) { "номера должны идти подряд: ждали $nextSeq, пришёл $seq" }
        advance(now)
        nextSeq++
        pending.addLast(now)
        sample(now)
    }

    /** @return true, если ответ учтён (не повтор и не чужой номер). */
    fun onReply(seq: Int, serverCount: Long, rttNs: Long, now: Long): Boolean {
        advance(now)
        if (seq < 0 || seq >= nextSeq || got.get(seq)) return false
        got.set(seq)
        recv++
        if (seq < expiredPtr) gotExpired++      // опоздавший: раньше мы считали его потерянным
        if (seq > maxReplySeq) {
            maxReplySeq = seq
            countAtMaxSeq = serverCount
        }
        if (serverCount > maxCount) maxCount = serverCount
        lastReplyAt = now
        val ms = rttNs / 1e6
        if (ms >= 0) {
            rtts.addLast(Rtt(now, ms))
            rttMin = minOf(rttMin, ms)
            rttSum += ms
            rttCount++
        }
        return true
    }

    /** Закрыть сессию: всё, на что не пришёл ответ, считаем потерянным. Вызывать, подождав timeoutMs после последней отправки. */
    fun rotate(now: Long) {
        advance(now + timeoutMs + 1)
        baseSent += nextSeq
        baseRecv += recv
        baseExpired += expiredPtr
        baseGotExpired += gotExpired
        baseUp += up()
        baseDown += down()
        baseUpRef += (maxReplySeq + 1).toLong()
        baseServerCount += maxCount
        nextSeq = 0; expiredPtr = 0; gotExpired = 0; recv = 0; got.clear(); pending.clear()
        maxReplySeq = -1; countAtMaxSeq = 0; maxCount = 0
    }

    fun snapshot(now: Long): LossStats {
        advance(now)
        val sent = baseSent + nextSeq
        val expired = baseExpired + expiredPtr
        val up = baseUp + up()
        val down = baseDown + down()
        val expiredLost = expired - (baseGotExpired + gotExpired)
        val lost = maxOf(expiredLost, up + down)
        val upRef = baseUpRef + maxReplySeq + 1
        val serverCount = baseServerCount + maxCount
        // окно: сравниваем с самым старым снимком не старше windowMs
        prune(now)
        val old = samples.firstOrNull()
        var wLoss = 0.0; var wUp = 0.0; var wDown = 0.0; var wSec = 0.0
        if (old != null) {
            val dExpired = expired - old.expired
            wSec = (now - old.t) / 1000.0
            if (dExpired > 0) wLoss = pct(maxOf(lost - old.lost, 0), dExpired)
            val dUpRef = upRef - old.upBase
            if (dUpRef > 0) wUp = pct(maxOf(up - old.up, 0), dUpRef)
            val dServer = serverCount - old.downBase
            if (dServer > 0) wDown = pct(maxOf(down - old.down, 0), dServer)
        }
        // задержка: avg/p95/max/джиттер — за окно, min — за всё время
        val win = rtts.filter { now - it.t <= windowMs }.map { it.ms }
        var avg = 0.0; var p95 = 0.0; var mx = 0.0; var jit = 0.0
        if (win.isNotEmpty()) {
            avg = win.average(); mx = win.max()
            val s = win.sorted()
            p95 = s[minOf(s.size - 1, (s.size * 0.95).toInt())]
            if (win.size > 1) jit = win.zipWithNext { a, b -> Math.abs(b - a) }.average()
        }
        return LossStats(
            sent = sent, received = baseRecv + recv, lostTotal = lost, lostUp = up, lostDown = down,
            lostUnknown = maxOf(lost - up - down, 0),
            lossPct = pct(lost, expired), upPct = pct(up, upRef), downPct = pct(down, serverCount),
            windowLossPct = wLoss, windowUpPct = wUp, windowDownPct = wDown, windowSeconds = wSec,
            rttMinMs = if (rttCount > 0) rttMin else 0.0, rttAvgMs = avg, rttP95Ms = p95, rttMaxMs = mx, jitterMs = jit,
            silenceMs = if (lastReplyAt < 0) -1 else now - lastReplyAt,
        )
    }

    // ---- внутреннее ----
    private fun up(): Long = if (maxReplySeq < 0) 0 else maxOf((maxReplySeq + 1) - countAtMaxSeq, 0)
    private fun down(): Long = maxOf(maxCount - recv, 0)

    private fun advance(now: Long) {
        while (pending.isNotEmpty() && now - pending.first() >= timeoutMs) {
            pending.removeFirst()
            if (got.get(expiredPtr)) gotExpired++
            expiredPtr++
        }
    }

    private fun sample(now: Long) {
        val expired = baseExpired + expiredPtr
        val up = baseUp + up()
        val down = baseDown + down()
        val lost = maxOf(expired - (baseGotExpired + gotExpired), up + down)
        samples.addLast(Sample(now, expired, lost, up, baseUpRef + maxReplySeq + 1, down, baseServerCount + maxCount))
        prune(now)
    }

    private fun prune(now: Long) {
        while (samples.isNotEmpty() && now - samples.first().t > windowMs) samples.removeFirst()
        while (rtts.isNotEmpty() && now - rtts.first().t > windowMs) rtts.removeFirst()
    }

    private fun pct(n: Long, d: Long): Double = if (d <= 0) 0.0 else n * 100.0 / d
}
