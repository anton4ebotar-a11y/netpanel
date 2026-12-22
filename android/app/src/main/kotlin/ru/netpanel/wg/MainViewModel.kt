package ru.netpanel.wg

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import ru.netpanel.core.HomeSpeed
import ru.netpanel.core.LossStats
import ru.netpanel.core.SpeedResult
import ru.netpanel.core.WebSpeed

enum class SpeedKind(val title: String) {
    HOME_DOWN("До дома: скачивание"),
    HOME_UP("До дома: выгрузка"),
    WEB_DOWN("Интернет: скачивание"),
    WEB_UP("Интернет: выгрузка"),
}

data class SpeedUi(
    val running: SpeedKind? = null,
    val liveMbps: Double = 0.0,
    val results: Map<SpeedKind, SpeedResult> = emptyMap(),
    val exitPoint: String? = null,
    val error: String? = null,
)

data class UiState(
    val summary: ConfigSummary? = null,
    val conn: WgController.State = WgController.State.DOWN,
    val info: TunnelInfo? = null,
    val message: String? = null,
    val monitoring: Boolean = false,
    val loss: LossStats? = null,
    val probeHost: String = "",
    val pps: Int = 20,
    val speed: SpeedUi = SpeedUi(),
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val a = app as NetPanelApp
    private val _ui = MutableStateFlow(UiState(probeHost = a.settings.probeHost, pps = a.settings.packetsPerSecond))
    val ui: StateFlow<UiState> = _ui

    @Volatile private var visible = true
    private var speedJob: Job? = null
    private var homeTest: HomeSpeed? = null
    private var webTest: WebSpeed? = null

    init {
        loadSummary()
        viewModelScope.launch {
            a.wg.state.collect { st ->
                _ui.update { it.copy(conn = st) }
                if (st == WgController.State.DOWN) stopMonitor()   // без туннеля эхо-сервис всё равно недоступен
            }
        }
        viewModelScope.launch {
            while (isActive) {
                if (visible) refresh()
                delay(500)
            }
        }
    }

    fun setVisible(v: Boolean) { visible = v }

    private suspend fun refresh() {
        val (info, loss) = withContext(Dispatchers.Default) { a.wg.info() to a.monitor.stats() }
        _ui.update { it.copy(info = info, loss = loss, monitoring = a.monitor.running) }
    }

    // ---- конфиг ----
    private fun loadSummary() {
        val text = a.store.load()
        val summary = text?.let { runCatching { WgController.summarize(WgController.parse(it)) }.getOrNull() }
        _ui.update { it.copy(summary = summary) }
        if (summary != null && a.settings.probeHost == "10.66.0.1" && summary.dns != null && summary.dns.startsWith("10.66.")) {
            // эхо-сервис живёт на том же адресе, что и DNS сервера WireGuard
            setProbeHost(summary.dns)
        }
    }

    fun importConfig(text: String) {
        try {
            val cfg = WgController.parse(text.trim() + "\n")
            require(cfg.peers.isNotEmpty()) { "В конфиге нет сервера ([Peer])" }
            a.store.save(text.trim() + "\n")
            loadSummary()
            toast("Конфиг сохранён. Ключ хранится в защищённом хранилище телефона.")
        } catch (e: Exception) {
            toast(e.message ?: "Не удалось прочитать конфиг")
        }
    }

    fun deleteConfig() {
        viewModelScope.launch {
            runCatching { a.wg.disconnect() }
            a.store.clear()
            loadSummary()
            toast("Конфиг удалён")
        }
    }

    // ---- туннель ----
    fun connect() {
        val text = a.store.load()
        if (text == null) { toast("Сначала импортируйте конфиг"); return }
        viewModelScope.launch {
            try { a.wg.connect(text) } catch (e: Exception) { toast(e.message ?: "Ошибка подключения") }
        }
    }

    fun disconnect() {
        viewModelScope.launch {
            try { a.wg.disconnect() } catch (e: Exception) { toast(e.message ?: "Ошибка отключения") }
        }
    }

    // ---- счётчик потерь ----
    fun toggleMonitor() {
        if (a.monitor.running) { stopMonitor(); return }
        if (a.wg.state.value != WgController.State.UP) { toast("Сначала включите туннель"); return }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                a.monitor.start(a.settings.probeHost, a.settings.packetsPerSecond)
                _ui.update { it.copy(monitoring = true) }
            } catch (e: Exception) {
                toast("Не удалось запустить счётчик: ${e.message}")
            }
        }
    }

    private fun stopMonitor() {
        viewModelScope.launch(Dispatchers.IO) {
            a.monitor.stop()
            _ui.update { it.copy(monitoring = false) }
        }
    }

    fun resetMonitor() {
        if (!a.monitor.running) return
        viewModelScope.launch(Dispatchers.IO) {
            a.monitor.start(a.settings.probeHost, a.settings.packetsPerSecond)
        }
    }

    fun setProbeHost(h: String) {
        a.settings.probeHost = h
        _ui.update { it.copy(probeHost = a.settings.probeHost) }
    }

    fun setPps(n: Int) {
        a.settings.packetsPerSecond = n
        _ui.update { it.copy(pps = a.settings.packetsPerSecond) }
    }

    // ---- спидтест ----
    fun runSpeed(kinds: List<SpeedKind>) {
        if (speedJob?.isActive == true) return
        if (a.wg.state.value != WgController.State.UP) { toast("Сначала включите туннель"); return }
        _ui.update { it.copy(speed = it.speed.copy(error = null)) }
        val host = a.settings.probeHost
        speedJob = viewModelScope.launch(Dispatchers.IO) {
            try {
                for (k in kinds) {
                    _ui.update { it.copy(speed = it.speed.copy(running = k, liveMbps = 0.0)) }
                    val res = when (k) {
                        SpeedKind.HOME_DOWN -> HomeSpeed(host).also { homeTest = it }.download(::live)
                        SpeedKind.HOME_UP -> HomeSpeed(host).also { homeTest = it }.upload(::live)
                        SpeedKind.WEB_DOWN -> WebSpeed().also { webTest = it }.download(::live)
                        SpeedKind.WEB_UP -> WebSpeed().also { webTest = it }.upload(::live)
                    }
                    _ui.update { it.copy(speed = it.speed.copy(results = it.speed.results + (k to res))) }
                }
                if (kinds.any { it == SpeedKind.WEB_DOWN || it == SpeedKind.WEB_UP }) {
                    val where = WebSpeed().whereAmI()
                    _ui.update { it.copy(speed = it.speed.copy(exitPoint = where)) }
                }
            } catch (e: InterruptedException) {
                // отменено кнопкой
            } catch (e: Exception) {
                _ui.update { it.copy(speed = it.speed.copy(error = describe(e))) }
            } finally {
                _ui.update { it.copy(speed = it.speed.copy(running = null, liveMbps = 0.0)) }
            }
        }
    }

    fun cancelSpeed() {
        homeTest?.cancel(); webTest?.cancel()
    }

    private fun live(mbps: Double) {
        _ui.update { it.copy(speed = it.speed.copy(liveMbps = mbps)) }
    }

    private fun describe(e: Exception): String = when (e) {
        is java.net.SocketTimeoutException, is java.net.ConnectException ->
            "Нет ответа от сервера. Для замера «до дома» на мини-ПК должен работать эхо-сервис (install-wg-probe.sh)."
        is java.net.UnknownHostException -> "Не удалось найти сервер: ${e.message}"
        else -> e.message ?: e.javaClass.simpleName
    }

    private fun toast(text: String) {
        _ui.update { it.copy(message = text) }
    }

    fun messageShown() {
        _ui.update { it.copy(message = null) }
    }

    override fun onCleared() {
        cancelSpeed()
    }
}
