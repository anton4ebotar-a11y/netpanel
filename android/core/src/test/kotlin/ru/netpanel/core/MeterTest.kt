package ru.netpanel.core

import org.junit.Assert.assertEquals
import org.junit.Test

class MeterTest {
    @Test
    fun warmupIsExcluded() {
        var t = 0L
        val m = Meter(1_000) { t }
        // первая секунда: медленно (1 МБ), дальше 12,5 МБ/с = 100 Мбит/с
        t = 500; m.add(500_000)
        t = 1_000; m.add(500_000)
        t = 2_000; m.add(12_500_000)
        t = 3_000; m.add(12_500_000)
        val r = m.result()
        assertEquals(100.0, r.mbps, 0.01)
        assertEquals(2.0, r.seconds, 0.001)
        assertEquals(26_000_000, r.bytes)
    }

    @Test
    fun shortTestFallsBackToWholeTime() {
        var t = 0L
        val m = Meter(1_000) { t }
        t = 400; m.add(1_000_000)
        val r = m.result()
        assertEquals(20.0, r.mbps, 0.01)   // 8 Мбит за 0,4 с
    }

    @Test
    fun homeUploadReportUsesServerCounters() {
        val h = HomeSpeed()
        val withWarm = h.reportRate(Protocol.UploadReport(totalBytes = 30_000_000, totalNs = 3_000_000_000L, warmBytes = 5_000_000, warmNs = 1_000_000_000L))
        assertEquals(100.0, withWarm.mbps, 0.001)      // 25 МБ за 2 с
        val noWarm = h.reportRate(Protocol.UploadReport(10_000_000, 1_000_000_000L, 0, 0))
        assertEquals(80.0, noWarm.mbps, 0.001)
    }
}
