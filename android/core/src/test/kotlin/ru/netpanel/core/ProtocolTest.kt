package ru.netpanel.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer

class ProtocolTest {
    @Test
    fun probeLayoutMatchesServer() {
        val p = Protocol.encodeProbe(0x01020304, 7, 0x1122334455667788L)
        assertEquals(64, p.size)
        // NPQ1 | session | seq | ts — как в wg-probe.py: struct ">4sIIQ"
        assertEquals("NPQ1", String(p, 0, 4))
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), p.copyOfRange(4, 8))
        assertArrayEquals(byteArrayOf(0, 0, 0, 7), p.copyOfRange(8, 12))
        assertArrayEquals(byteArrayOf(0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88.toByte()), p.copyOfRange(12, 20))
        assertTrue(p.copyOfRange(20, 64).all { it == 0.toByte() })
    }

    private fun reply(session: Int, seq: Int, ts: Long, count: Long, magic: String = "NPR1"): ByteArray =
        ByteBuffer.allocate(24).put(magic.toByteArray()).putInt(session).putInt(seq).putLong(ts).putInt(count.toInt()).array()

    @Test
    fun replyIsDecodedIncludingUnsignedCount() {
        val r = Protocol.decodeReply(reply(-5, 9, 42L, 0xFFFFFFF0L), 24)!!
        assertEquals(Protocol.Reply(-5, 9, 42L, 0xFFFFFFF0L), r)
    }

    @Test
    fun badRepliesAreRejected() {
        assertNull(Protocol.decodeReply(reply(1, 1, 1, 1, "XXXX"), 24))
        assertNull(Protocol.decodeReply(reply(1, 1, 1, 1), 23))
        assertNull(Protocol.decodeReply(ByteArray(0), 0))
    }

    @Test
    fun speedHeaderAndReport() {
        val h = Protocol.speedHeader('U', 8)
        assertEquals(8, h.size)
        assertEquals("NPS1", String(h, 0, 4))
        assertEquals('U'.code.toByte(), h[4])
        assertEquals(8.toByte(), h[5])
        val rep = ByteBuffer.allocate(32).putLong(1000).putLong(2_000_000_000L).putLong(100).putLong(1_000_000_000L).array()
        assertEquals(Protocol.UploadReport(1000, 2_000_000_000L, 100, 1_000_000_000L), Protocol.decodeUploadReport(rep))
        runCatching { Protocol.speedHeader('X', 8) }.let { assertTrue(it.isFailure) }
        runCatching { Protocol.speedHeader('D', 21) }.let { assertTrue(it.isFailure) }
    }
}
