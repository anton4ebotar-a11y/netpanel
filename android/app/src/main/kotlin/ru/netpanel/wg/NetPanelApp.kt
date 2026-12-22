package ru.netpanel.wg

import android.app.Application
import android.content.Context
import ru.netpanel.core.EchoClient
import ru.netpanel.core.LossStats
import ru.netpanel.core.Protocol

class NetPanelApp : Application() {
    lateinit var wg: WgController
        private set
    lateinit var store: ConfigStore
        private set
    lateinit var settings: Settings
        private set
    val monitor = LossMonitor()

    override fun onCreate() {
        super.onCreate()
        wg = WgController(this)
        store = ConfigStore(this)
        settings = Settings(this)
    }
}

/** Мелкие настройки (не секретные): адрес эхо-сервиса и частота проб. */
class Settings(ctx: Context) {
    private val p = ctx.getSharedPreferences("settings", Context.MODE_PRIVATE)
    var probeHost: String
        get() = p.getString("probe_host", null) ?: Protocol.DEFAULT_HOST
        set(v) { p.edit().putString("probe_host", v.trim()).apply() }
    var packetsPerSecond: Int
        get() = p.getInt("pps", 20)
        set(v) { p.edit().putInt("pps", v.coerceIn(5, 50)).apply() }
}

/** Живёт в приложении, а не в экране: счётчик потерь продолжает работать, пока экран закрыт, а туннель включён. */
class LossMonitor {
    private var client: EchoClient? = null
    val running: Boolean @Synchronized get() = client != null

    @Synchronized
    fun start(host: String, pps: Int) {
        client?.stop()
        client = EchoClient(host, Protocol.UDP_PORT, pps).also { it.start() }
    }

    @Synchronized
    fun stop() {
        client?.stop()
        client = null
    }

    @Synchronized
    fun stats(): LossStats? = client?.stats()
}
