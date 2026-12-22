package ru.netpanel.wg

import android.content.Context
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream

/** Что показать про конфиг. Приватный ключ и общий секрет сюда не попадают. */
data class ConfigSummary(
    val address: String,
    val endpoint: String,
    val allowed: String,
    val fullTunnel: Boolean,
    val dns: String?,
)

data class TunnelInfo(val rx: Long, val tx: Long, val handshakeAgeSec: Long?)

class WgController(context: Context) {
    enum class State { DOWN, CONNECTING, UP }

    private val backend = GoBackend(context.applicationContext)
    private val _state = MutableStateFlow(State.DOWN)
    val state: StateFlow<State> = _state

    private val tunnel = object : Tunnel {
        override fun getName(): String = "netpanel"
        override fun onStateChange(newState: Tunnel.State) {
            _state.value = if (newState == Tunnel.State.UP) State.UP else State.DOWN
        }
    }

    init {
        // приложение могли перезапустить, пока туннель уже был поднят
        runCatching { if (backend.getState(tunnel) == Tunnel.State.UP) _state.value = State.UP }
    }

    /** Бросает исключение с понятным текстом, если конфиг плохой или туннель не поднялся. */
    suspend fun connect(configText: String) = withContext(Dispatchers.IO) {
        val cfg = parse(configText)
        _state.value = State.CONNECTING
        try {
            backend.setState(tunnel, Tunnel.State.UP, cfg)
            _state.value = State.UP
        } catch (e: Exception) {
            _state.value = State.DOWN
            throw IllegalStateException("Не удалось включить туннель: ${e.message ?: e.javaClass.simpleName}", e)
        }
    }

    suspend fun disconnect() = withContext(Dispatchers.IO) {
        try {
            backend.setState(tunnel, Tunnel.State.DOWN, null)
        } finally {
            _state.value = State.DOWN
        }
    }

    fun info(): TunnelInfo? = if (_state.value != State.UP) null else runCatching {
        val st = backend.getStatistics(tunnel)
        val key = st.peers().firstOrNull()
        val hs = key?.let { st.peer(it)?.latestHandshakeEpochMillis() } ?: 0L
        TunnelInfo(st.totalRx(), st.totalTx(), if (hs > 0) (System.currentTimeMillis() - hs) / 1000 else null)
    }.getOrNull()

    companion object {
        fun parse(text: String): Config = try {
            Config.parse(ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)))
        } catch (e: Exception) {
            throw IllegalArgumentException("Это не конфиг WireGuard: ${e.message ?: e.javaClass.simpleName}", e)
        }

        fun summarize(cfg: Config): ConfigSummary {
            val iface = cfg.getInterface()
            val peer = cfg.peers.firstOrNull()
            val allowed = peer?.allowedIps?.map { it.toString() } ?: emptyList()
            return ConfigSummary(
                address = iface.addresses.joinToString(", ") { it.toString() },
                endpoint = peer?.endpoint?.orElse(null)?.toString() ?: "—",
                allowed = allowed.joinToString(", "),
                fullTunnel = allowed.any { it == "0.0.0.0/0" },
                dns = iface.dnsServers.firstOrNull()?.hostAddress,
            )
        }
    }
}
