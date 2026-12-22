package ru.netpanel.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.SocketTimeoutException
import java.security.SecureRandom

/**
 * Шлёт пронумерованные UDP-пакеты на эхо-сервис мини-ПК и считает потери вверх/вниз, задержку и джиттер.
 * Работает в двух своих потоках, [stats] можно вызывать откуда угодно.
 */
class EchoClient(
    private val host: String = Protocol.DEFAULT_HOST,
    private val port: Int = Protocol.UDP_PORT,
    private val packetsPerSecond: Int = 20,
    private val timeoutMs: Long = 1_500,
    private val sessionPackets: Int = Protocol.SESSION_PACKETS,
    private val clock: () -> Long = { System.nanoTime() / 1_000_000 },
) {
    private val tracker = LossTracker(timeoutMs = timeoutMs)
    private val lock = Any()
    @Volatile private var running = false
    @Volatile private var session = SecureRandom().nextInt()
    private var socket: DatagramSocket? = null
    private var threads: List<Thread> = emptyList()

    val isRunning: Boolean get() = running

    fun start() {
        if (running) return
        val s = DatagramSocket()
        s.soTimeout = 200
        s.connect(InetSocketAddress(InetAddress.getByName(host), port))
        socket = s
        running = true
        threads = listOf(
            Thread({ sendLoop(s) }, "echo-send").apply { isDaemon = true; start() },
            Thread({ recvLoop(s) }, "echo-recv").apply { isDaemon = true; start() },
        )
    }

    fun stop() {
        running = false
        socket?.close()
        threads.forEach { it.join(1_000) }
        threads = emptyList()
        socket = null
    }

    fun stats(): LossStats = synchronized(lock) { tracker.snapshot(clock()) }

    private fun sendLoop(s: DatagramSocket) {
        val interval = 1_000_000_000L / packetsPerSecond.coerceIn(1, 100)
        var next = System.nanoTime()
        var seq = 0
        while (running) {
            try {
                if (seq >= sessionPackets) {
                    // дождаться последних ответов и начать новую сессию (сервер помнит номера только до предела)
                    Thread.sleep(timeoutMs + 100)
                    synchronized(lock) { tracker.rotate(clock()); session = SecureRandom().nextInt() }
                    seq = 0
                    next = System.nanoTime()
                }
                val ts = System.nanoTime()
                val data = Protocol.encodeProbe(session, seq, ts)
                synchronized(lock) { tracker.onSent(seq, clock()) }
                s.send(DatagramPacket(data, data.size))
                seq++
            } catch (e: java.io.IOException) {
                if (!running) return
                // сети нет (например, туннель переподключается): пакет считается потерянным, продолжаем
                seq++
            } catch (e: InterruptedException) {
                return
            }
            next += interval
            val wait = (next - System.nanoTime()) / 1_000_000
            if (wait > 0) {
                try { Thread.sleep(wait) } catch (e: InterruptedException) { return }
            } else if (wait < -1_000) {
                next = System.nanoTime() // сильно отстали (сон телефона) — не отправляем «пачкой»
            }
        }
    }

    private fun recvLoop(s: DatagramSocket) {
        val buf = ByteArray(512)
        val pkt = DatagramPacket(buf, buf.size)
        while (running) {
            try {
                pkt.length = buf.size
                s.receive(pkt)
            } catch (e: SocketTimeoutException) {
                continue
            } catch (e: java.io.IOException) {
                if (!running) return
                try { Thread.sleep(50) } catch (_: InterruptedException) { return }
                continue
            }
            val now = System.nanoTime()
            val r = Protocol.decodeReply(buf, pkt.length) ?: continue
            synchronized(lock) {
                if (r.session == session) tracker.onReply(r.seq, r.count, now - r.tsNs, clock())
            }
        }
    }
}
