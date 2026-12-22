package ru.netpanel.core

import java.nio.ByteBuffer
import java.nio.ByteOrder

/** Протокол эхо-сервиса и спидтеста на мини-ПК (deploy/wg-probe.py). Всё в сетевом порядке байт. */
object Protocol {
    const val DEFAULT_HOST = "10.66.0.1"
    const val UDP_PORT = 51821
    const val TCP_PORT = 51822

    /** Клиент меняет сессию раньше, чем сервер перестанет различать номера (у сервера предел 1 000 000). */
    const val SESSION_PACKETS = 500_000

    const val PROBE_SIZE = 64
    private const val REPLY_SIZE = 24
    private val MAGIC_Q = byteArrayOf('N'.code.toByte(), 'P'.code.toByte(), 'Q'.code.toByte(), '1'.code.toByte())
    private val MAGIC_R = byteArrayOf('N'.code.toByte(), 'P'.code.toByte(), 'R'.code.toByte(), '1'.code.toByte())
    private val MAGIC_S = byteArrayOf('N'.code.toByte(), 'P'.code.toByte(), 'S'.code.toByte(), '1'.code.toByte())

    /** Ответ сервера: [count] — сколько разных пакетов этой сессии сервер уже получил. */
    data class Reply(val session: Int, val seq: Int, val tsNs: Long, val count: Long)

    fun encodeProbe(session: Int, seq: Int, tsNs: Long): ByteArray {
        val b = ByteBuffer.allocate(PROBE_SIZE).order(ByteOrder.BIG_ENDIAN)
        b.put(MAGIC_Q).putInt(session).putInt(seq).putLong(tsNs)
        return b.array() // остаток — нули: сервер требует не меньше 48 байт
    }

    fun decodeReply(buf: ByteArray, len: Int): Reply? {
        if (len < REPLY_SIZE) return null
        val b = ByteBuffer.wrap(buf, 0, len).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(4).also { b.get(it) }
        if (!magic.contentEquals(MAGIC_R)) return null
        val session = b.getInt()
        val seq = b.getInt()
        val ts = b.getLong()
        val count = b.getInt().toLong() and 0xFFFFFFFFL
        return Reply(session, seq, ts, count)
    }

    /** Заголовок TCP-спидтеста: режим 'D' (скачивание) или 'U' (выгрузка) и длительность в секундах. */
    fun speedHeader(mode: Char, secs: Int): ByteArray {
        require(mode == 'D' || mode == 'U') { "режим D или U" }
        require(secs in 1..20) { "секунды: 1..20" }
        return MAGIC_S + byteArrayOf(mode.code.toByte(), secs.toByte(), 0, 0)
    }

    data class UploadReport(val totalBytes: Long, val totalNs: Long, val warmBytes: Long, val warmNs: Long)

    fun decodeUploadReport(buf: ByteArray): UploadReport {
        require(buf.size == 32) { "отчёт сервера — 32 байта" }
        val b = ByteBuffer.wrap(buf).order(ByteOrder.BIG_ENDIAN)
        return UploadReport(b.getLong(), b.getLong(), b.getLong(), b.getLong())
    }
}
