package ru.netpanel.core

import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedReader
import java.io.File
import java.net.ServerSocket

/** Проверка настоящим сервером deploy/wg-probe.py на 127.0.0.1: протокол Kotlin и Python должен совпадать байт в байт. */
class ServerIntegrationTest {
    private var proc: Process? = null
    private var udp = 0
    private var tcp = 0

    @Before
    fun startServer() {
        val script = System.getProperty("probe.script")
        assumeTrue("нет wg-probe.py ($script)", script != null && File(script).exists())
        val py = listOf("python3", "python").firstOrNull { runCatching { ProcessBuilder(it, "--version").start().waitFor() == 0 }.getOrDefault(false) }
        assumeTrue("нет python3", py != null)
        fun freePort() = ServerSocket(0).use { it.localPort }
        udp = freePort(); tcp = freePort()
        proc = ProcessBuilder(py, script, "--bind", "127.0.0.1", "--udp-port", "$udp", "--tcp-port", "$tcp", "--allow", "127.0.0.0/8")
            .redirectErrorStream(true).start()
        val line = BufferedReader(proc!!.inputStream.reader()).readLine()
        assertTrue("сервер не стартовал: $line", line != null && line.startsWith("wg-probe:"))
    }

    @After
    fun stopServer() { proc?.destroy() }

    @Test
    fun echoClientSeesNoLossOnLoopback() {
        val c = EchoClient("127.0.0.1", udp, packetsPerSecond = 50, timeoutMs = 500)
        c.start()
        Thread.sleep(2_500)
        val st = c.stats()
        c.stop()
        assertTrue("отправлено ${st.sent}", st.sent in 90..140)
        assertTrue("получено ${st.received}", st.received >= st.sent - 40)   // последние ещё в полёте
        assertEquals(0, st.lostUp)
        assertEquals(0, st.lostDown)
        assertTrue("задержка ${st.rttAvgMs}", st.rttAvgMs in 0.0..50.0)
        assertTrue(st.silenceMs in 0..500)
    }

    @Test
    fun echoClientRotatesSessionAndKeepsCounting() {
        val c = EchoClient("127.0.0.1", udp, packetsPerSecond = 100, timeoutMs = 300, sessionPackets = 100)
        c.start()
        Thread.sleep(3_500)
        val st = c.stats()
        c.stop()
        assertTrue("за 3,5 с и две смены сессии отправлено ${st.sent}", st.sent > 200)
        assertEquals(0, st.lostUp)
        assertEquals(0, st.lostDown)
        assertTrue("потеряно ${st.lostTotal}", st.lostTotal <= 2)
    }

    @Test
    fun homeSpeedDownloadAndUpload() {
        val s = HomeSpeed("127.0.0.1", tcp, streams = 2, seconds = 3)
        val progress = mutableListOf<Double>()
        val d = s.download { progress += it }
        assertTrue("скачивание ${d.mbps} Мбит/с", d.mbps > 100)
        assertTrue("прогресс сообщался", progress.size >= 4)
        val u = HomeSpeed("127.0.0.1", tcp, streams = 2, seconds = 3).upload()
        assertTrue("выгрузка ${u.mbps} Мбит/с", u.mbps > 100)
        assertTrue(u.seconds in 2.5..4.5)
    }

    @Test
    fun speedTestCanBeCancelled() {
        val s = HomeSpeed("127.0.0.1", tcp, streams = 1, seconds = 10)
        Thread { Thread.sleep(600); s.cancel() }.start()
        val t0 = System.nanoTime()
        val r = runCatching { s.download() }
        assertTrue(r.exceptionOrNull() is InterruptedException)
        assertTrue("отмена заняла ${(System.nanoTime() - t0) / 1e9} с", (System.nanoTime() - t0) < 4_000_000_000L)
    }
}
