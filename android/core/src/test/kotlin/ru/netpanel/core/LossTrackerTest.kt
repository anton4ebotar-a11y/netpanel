package ru.netpanel.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Random

/**
 * Модель сети: каждый пакет может потеряться на пути к серверу (up) или на обратном пути (down).
 * Сервер, как настоящий, считает полученные разные пакеты и кладёт счётчик в ответ.
 */
private class Sim(val tracker: LossTracker, val rttMs: Long = 20) {
    var now = 0L
    var seq = 0
    var serverCount = 0L
    var trueUp = 0
    var trueDown = 0

    fun packet(lostUp: Boolean = false, lostDown: Boolean = false) {
        tracker.onSent(seq, now)
        if (lostUp) trueUp++ else {
            serverCount++
            if (lostDown) trueDown++ else tracker.onReply(seq, serverCount, rttMs * 1_000_000, now + rttMs)
        }
        seq++
        now += 50
    }
}

class LossTrackerTest {
    @Test
    fun noLossGivesZeros() {
        val t = LossTracker(); val s = Sim(t)
        repeat(200) { s.packet() }
        val st = t.snapshot(s.now + 2_000)
        assertEquals(200, st.sent)
        assertEquals(200, st.received)
        assertEquals(0, st.lostTotal)
        assertEquals(0.0, st.lossPct, 0.0)
        assertEquals(20.0, st.rttAvgMs, 0.01)
        assertEquals(0.0, st.jitterMs, 0.001)
    }

    @Test
    fun upstreamLossIsAttributedToUp() {
        val t = LossTracker(); val s = Sim(t)
        repeat(100) { i -> s.packet(lostUp = i in setOf(10, 11, 50)) }
        val st = t.snapshot(s.now + 2_000)
        assertEquals(3, st.lostUp)
        assertEquals(0, st.lostDown)
        assertEquals(3, st.lostTotal)
        assertEquals(3.0, st.lossPct, 0.01)
    }

    @Test
    fun downstreamLossIsAttributedToDown() {
        val t = LossTracker(); val s = Sim(t)
        repeat(100) { i -> s.packet(lostDown = i in setOf(5, 6, 7, 60)) }
        val st = t.snapshot(s.now + 2_000)
        assertEquals(0, st.lostUp)
        assertEquals(4, st.lostDown)
        assertEquals(4, st.lostTotal)
    }

    @Test
    fun randomLossBothWaysMatchesTruth() {
        val rnd = Random(42)
        val t = LossTracker(); val s = Sim(t)
        repeat(5000) { s.packet(lostUp = rnd.nextDouble() < 0.03, lostDown = rnd.nextDouble() < 0.05) }
        s.packet(); s.packet()   // последние два дошли: счётчики «подтянулись» до конца
        val st = t.snapshot(s.now + 2_000)
        assertEquals(s.trueUp.toLong(), st.lostUp)
        assertEquals(s.trueDown.toLong(), st.lostDown)
        assertEquals(s.trueUp + s.trueDown.toLong(), st.lostTotal)
        assertEquals(0, st.lostUnknown)
    }

    @Test
    fun tailLossIsUnknownUntilNextReply() {
        val t = LossTracker(); val s = Sim(t)
        repeat(20) { s.packet() }
        repeat(10) { s.packet(lostUp = true) }   // связь пропала: ответов нет
        val mid = t.snapshot(s.now + 2_000)
        assertEquals(10, mid.lostTotal)
        assertEquals(10, mid.lostUnknown)        // кто виноват — пока неизвестно
        assertEquals(0, mid.lostUp)
        s.packet()                               // связь вернулась
        val end = t.snapshot(s.now + 2_000)
        assertEquals(10, end.lostUp)
        assertEquals(0, end.lostUnknown)
    }

    @Test
    fun lateReplyIsNotCountedAsLoss() {
        val t = LossTracker(timeoutMs = 1_000)
        t.onSent(0, 0); t.onSent(1, 50)
        t.onReply(1, 2, 20_000_000, 70)
        assertEquals(1, t.snapshot(2_000).lostTotal)     // нулевой не пришёл за таймаут
        t.onReply(0, 1, 2_000_000_000, 2_100)            // и вот он приехал с опозданием
        assertEquals(0, t.snapshot(2_200).lostTotal)
        assertEquals(false, t.onReply(0, 1, 1, 2_300))   // повтор игнорируется
    }

    @Test
    fun windowShowsRecentLossOnly() {
        val t = LossTracker(windowMs = 10_000); val s = Sim(t)
        repeat(400) { i -> s.packet(lostUp = i < 100 && i % 2 == 0) }   // 20 секунд: в первые 5 секунд было 50% вверх
        val st = t.snapshot(s.now + 2_000)
        assertTrue("за всё время потери есть: ${st.lossPct}", st.lossPct > 5)
        assertEquals("в последние 10 секунд потерь нет", 0.0, st.windowLossPct, 0.001)
        assertEquals(0.0, st.windowUpPct, 0.001)
    }

    @Test
    fun rotationKeepsTotals() {
        val t = LossTracker(); val s = Sim(t)
        repeat(100) { i -> s.packet(lostUp = i == 10, lostDown = i == 20) }
        t.rotate(s.now)
        s.seq = 0; s.serverCount = 0               // новая сессия: сервер считает с нуля
        repeat(100) { i -> s.packet(lostUp = i == 30, lostDown = i == 40 || i == 41) }
        s.packet()
        val st = t.snapshot(s.now + 2_000)
        assertEquals(201, st.sent)
        assertEquals(2, st.lostUp)
        assertEquals(3, st.lostDown)
        assertEquals(5, st.lostTotal)
    }

    @Test
    fun jitterAndPercentileFollowRtt() {
        val t = LossTracker()
        val rtts = listOf(20L, 40L, 20L, 40L, 20L, 100L)
        rtts.forEachIndexed { i, r ->
            t.onSent(i, i * 50L)
            t.onReply(i, i + 1L, r * 1_000_000, i * 50L + r)
        }
        val st = t.snapshot(1_000)
        assertEquals(20.0, st.rttMinMs, 0.001)
        assertEquals(100.0, st.rttMaxMs, 0.001)
        assertEquals(240.0 / 6, st.rttAvgMs, 0.001)
        assertEquals((20.0 + 20 + 20 + 20 + 80) / 5, st.jitterMs, 0.001)
    }

    @Test
    fun silenceIsReported() {
        val t = LossTracker()
        assertEquals(-1, t.snapshot(0).silenceMs)
        t.onSent(0, 0); t.onReply(0, 1, 1_000_000, 10)
        assertEquals(4_990, t.snapshot(5_000).silenceMs)
    }
}
