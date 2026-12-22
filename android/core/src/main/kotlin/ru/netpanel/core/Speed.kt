package ru.netpanel.core

import java.io.InputStream
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/** Результат одного замера. [mbps] — мегабиты в секунду (1 Мбит = 10^6 бит). */
data class SpeedResult(val mbps: Double, val bytes: Long, val seconds: Double)

/** Не даёт замеру «разгоняться»: первые [WARMUP_MS] миллисекунд (медленный старт TCP) в итог не входят. */
internal class Meter(private val warmupMs: Long, private val now: () -> Long = { System.nanoTime() / 1_000_000 }) {
    private val startMs = now()
    private var warmAt = -1L
    private var warmBytes = 0L
    @Volatile var total = 0L
        private set

    fun add(n: Int) {
        total += n
        if (warmAt < 0 && now() - startMs >= warmupMs) { warmAt = now(); warmBytes = total }
    }

    /** Скорость после прогрева; если прогрев не успел завершиться — за всё время. */
    fun result(): SpeedResult {
        val end = now()
        return if (warmAt in 0 until end) {
            val sec = (end - warmAt) / 1000.0
            SpeedResult(rate(total - warmBytes, sec), total, sec)
        } else {
            val sec = ((end - startMs).coerceAtLeast(1)) / 1000.0
            SpeedResult(rate(total, sec), total, sec)
        }
    }

    private fun rate(bytes: Long, sec: Double) = if (sec <= 0) 0.0 else bytes * 8 / sec / 1e6
}

const val WARMUP_MS = 1_000L

/** Спидтест до мини-ПК по TCP через туннель (сервер — deploy/wg-probe.py, порт 51822). */
class HomeSpeed(
    private val host: String = Protocol.DEFAULT_HOST,
    private val port: Int = Protocol.TCP_PORT,
    private val streams: Int = 4,
    private val seconds: Int = 8,
) {
    private val cancelled = AtomicBoolean(false)
    fun cancel() { cancelled.set(true) }

    /** [onProgress] вызывается примерно 4 раза в секунду с текущей скоростью (Мбит/с). */
    fun download(onProgress: (Double) -> Unit = {}): SpeedResult = run('D', onProgress)
    fun upload(onProgress: (Double) -> Unit = {}): SpeedResult = run('U', onProgress)

    private fun run(mode: Char, onProgress: (Double) -> Unit): SpeedResult {
        val meters = List(streams) { Meter(WARMUP_MS) }
        val uploadReports = arrayOfNulls<Protocol.UploadReport>(streams)
        val errors = mutableListOf<Throwable>()
        val threads = List(streams) { i ->
            Thread({
                try {
                    if (mode == 'D') downloadStream(meters[i]) else uploadReports[i] = uploadStream(meters[i])
                } catch (e: Throwable) {
                    synchronized(errors) { errors += e }
                }
            }, "speed-$mode-$i").apply { isDaemon = true; start() }
        }
        Progress.poll(threads, meters, cancelled, onProgress)
        threads.forEach { it.join() }
        if (cancelled.get()) throw InterruptedException("отменено")
        synchronized(errors) { if (errors.isNotEmpty() && meters.all { it.total == 0L }) throw errors.first() }
        return if (mode == 'D') {
            val r = meters.map { it.result() }
            SpeedResult(r.sumOf { it.mbps }, r.sumOf { it.bytes }, r.maxOf { it.seconds })
        } else {
            // выгрузку считает сервер: сколько байт он реально принял и за какое время
            val r = uploadReports.filterNotNull().map(::reportRate)
            if (r.isEmpty()) meters.map { it.result() }.let { m -> SpeedResult(m.sumOf { it.mbps }, m.sumOf { it.bytes }, m.maxOf { it.seconds }) }
            else SpeedResult(r.sumOf { it.mbps }, r.sumOf { it.bytes }, r.maxOf { it.seconds })
        }
    }

    internal fun reportRate(rep: Protocol.UploadReport): SpeedResult {
        val warm = rep.warmNs > 0 && rep.totalNs > rep.warmNs
        val bytes = if (warm) rep.totalBytes - rep.warmBytes else rep.totalBytes
        val ns = if (warm) rep.totalNs - rep.warmNs else rep.totalNs
        val sec = ns / 1e9
        return SpeedResult(if (sec <= 0) 0.0 else bytes * 8 / sec / 1e6, rep.totalBytes, rep.totalNs / 1e9)
    }

    private fun connect(): Socket {
        val s = Socket()
        s.tcpNoDelay = true
        s.connect(InetSocketAddress(host, port), 5_000)
        s.soTimeout = (seconds + 6) * 1000
        return s
    }

    private fun downloadStream(m: Meter) {
        connect().use { s ->
            s.getOutputStream().apply { write(Protocol.speedHeader('D', seconds)); flush() }
            val buf = ByteArray(65536)
            val input = s.getInputStream()
            while (!cancelled.get()) {
                val n = input.read(buf)
                if (n < 0) break
                m.add(n)
            }
        }
    }

    private fun uploadStream(m: Meter): Protocol.UploadReport {
        connect().use { s ->
            val out = s.getOutputStream()
            out.write(Protocol.speedHeader('U', seconds)); out.flush()
            val chunk = ByteArray(65536).also { SecureRandom().nextBytes(it) }
            val end = System.nanoTime() + seconds * 1_000_000_000L
            while (System.nanoTime() < end && !cancelled.get()) {
                out.write(chunk)
                m.add(chunk.size)
            }
            out.flush()
            s.shutdownOutput()
            val rep = ByteArray(32)
            var got = 0
            val input: InputStream = s.getInputStream()
            while (got < rep.size) {
                val n = input.read(rep, got, rep.size - got)
                if (n < 0) throw java.io.EOFException("сервер не прислал отчёт")
                got += n
            }
            return Protocol.decodeUploadReport(rep)
        }
    }
}

/** Спидтест до интернета через туннель (публичный сервер Cloudflare). Если у клиента режим «только домашняя сеть», трафик пойдёт мимо туннеля. */
class WebSpeed(
    private val downUrl: String = "https://speed.cloudflare.com/__down?bytes=200000000",
    private val upUrl: String = "https://speed.cloudflare.com/__up",
    private val streams: Int = 4,
    private val seconds: Int = 8,
) {
    private val cancelled = AtomicBoolean(false)
    fun cancel() { cancelled.set(true) }

    fun download(onProgress: (Double) -> Unit = {}): SpeedResult = run(onProgress) { m -> downloadStream(m) }
    fun upload(onProgress: (Double) -> Unit = {}): SpeedResult = run(onProgress) { m -> uploadStream(m) }

    private fun run(onProgress: (Double) -> Unit, body: (Meter) -> Unit): SpeedResult {
        val meters = List(streams) { Meter(WARMUP_MS) }
        val errors = mutableListOf<Throwable>()
        val threads = List(streams) { i ->
            Thread({
                try { body(meters[i]) } catch (e: Throwable) { synchronized(errors) { errors += e } }
            }, "web-speed-$i").apply { isDaemon = true; start() }
        }
        Progress.poll(threads, meters, cancelled, onProgress)
        threads.forEach { it.join() }
        if (cancelled.get()) throw InterruptedException("отменено")
        synchronized(errors) { if (errors.isNotEmpty() && meters.all { it.total == 0L }) throw errors.first() }
        val r = meters.map { it.result() }
        return SpeedResult(r.sumOf { it.mbps }, r.sumOf { it.bytes }, r.maxOf { it.seconds })
    }

    private fun open(url: String): HttpURLConnection =
        (URL(url).openConnection() as HttpURLConnection).apply {
            connectTimeout = 6_000; readTimeout = 10_000; useCaches = false
            setRequestProperty("User-Agent", "NetPanel/1.0")
        }

    private fun downloadStream(m: Meter) {
        val c = open(downUrl)
        try {
            val end = System.nanoTime() + seconds * 1_000_000_000L
            val buf = ByteArray(65536)
            c.inputStream.use { input ->
                while (System.nanoTime() < end && !cancelled.get()) {
                    val n = input.read(buf)
                    if (n < 0) break
                    m.add(n)
                }
            }
        } finally { c.disconnect() }
    }

    private fun uploadStream(m: Meter) {
        val c = open(upUrl)
        try {
            c.requestMethod = "POST"; c.doOutput = true
            c.setChunkedStreamingMode(65536)
            val chunk = ByteArray(65536).also { SecureRandom().nextBytes(it) }
            val end = System.nanoTime() + seconds * 1_000_000_000L
            c.outputStream.use { out ->
                while (System.nanoTime() < end && !cancelled.get()) {
                    out.write(chunk)
                    m.add(chunk.size)
                }
            }
            runCatching { c.responseCode }   // дочитать ответ, чтобы соединение закрылось штатно
        } finally { c.disconnect() }
    }

    /** Определяет, откуда мы выходим в интернет: публичный адрес и страна по данным Cloudflare. */
    fun whereAmI(): String? = runCatching {
        val c = open("https://speed.cloudflare.com/meta")
        try {
            val text = c.inputStream.bufferedReader().readText()
            val ip = Regex("\"clientIp\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
            val country = Regex("\"country\"\\s*:\\s*\"([^\"]+)\"").find(text)?.groupValues?.get(1)
            if (ip == null) null else if (country == null) ip else "$ip ($country)"
        } finally { c.disconnect() }
    }.getOrNull()
}

internal object Progress {
    /** Раз в 250 мс считает суммарную скорость по [meters] и сообщает её, пока работают [threads]. */
    fun poll(threads: List<Thread>, meters: List<Meter>, cancelled: AtomicBoolean, onProgress: (Double) -> Unit) {
        var last = meters.sumOf { it.total }
        var lastT = System.nanoTime()
        while (threads.any { it.isAlive } && !cancelled.get()) {
            try { Thread.sleep(250) } catch (e: InterruptedException) { cancelled.set(true); break }
            val t = System.nanoTime()
            val cur = meters.sumOf { it.total }
            val dt = (t - lastT) / 1e9
            if (dt > 0) onProgress((cur - last) * 8 / dt / 1e6)
            last = cur; lastT = t
        }
    }
}
