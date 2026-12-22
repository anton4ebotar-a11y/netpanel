package ru.netpanel.wg

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import ru.netpanel.core.LossStats
import ru.netpanel.core.SpeedResult
import java.util.Locale

private val Good = Color(0xFF2EAD6D)
private val Warn = Color(0xFFD9A400)
private val Bad = Color(0xFFD64545)

@Composable
fun AppUi(
    state: UiState,
    onToggleTunnel: () -> Unit,
    onScanQr: () -> Unit,
    onPickFile: () -> Unit,
    onPaste: () -> Unit,
    vm: MainViewModel,
) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
        val snack = remember { SnackbarHostState() }
        var tab by remember { mutableIntStateOf(0) }
        LaunchedEffect(state.message) {
            state.message?.let { snack.showSnackbar(it); vm.messageShown() }
        }
        Scaffold(
            snackbarHost = { SnackbarHost(snack) },
            bottomBar = {
                NavigationBar {
                    listOf("Туннель" to "🔌", "Потери" to "📉", "Скорость" to "⚡").forEachIndexed { i, (name, icon) ->
                        NavigationBarItem(selected = tab == i, onClick = { tab = i }, icon = { Text(icon) }, label = { Text(name) })
                    }
                }
            },
        ) { pad ->
            Column(
                Modifier.padding(pad).fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                when (tab) {
                    0 -> TunnelTab(state, onToggleTunnel, onScanQr, onPickFile, onPaste, vm)
                    1 -> LossTab(state, vm)
                    else -> SpeedTab(state, vm)
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Туннель

@Composable
private fun TunnelTab(
    s: UiState, onToggle: () -> Unit, onScan: () -> Unit, onFile: () -> Unit, onPaste: () -> Unit, vm: MainViewModel,
) {
    var confirmDelete by remember { mutableStateOf(false) }
    val up = s.conn == WgController.State.UP
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                when (s.conn) {
                    WgController.State.UP -> "Подключено"
                    WgController.State.CONNECTING -> "Подключаюсь…"
                    WgController.State.DOWN -> "Отключено"
                },
                fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = if (up) Good else MaterialTheme.colorScheme.onSurface,
            )
            if (up) {
                val i = s.info
                Text("Рукопожатие: " + (i?.handshakeAgeSec?.let { "$it с назад" } ?: "ещё не было"))
                if (i != null) Text("Получено ${bytes(i.rx)}, отправлено ${bytes(i.tx)}")
            }
            Button(
                onClick = onToggle, enabled = s.summary != null && s.conn != WgController.State.CONNECTING,
                modifier = Modifier.fillMaxWidth().height(52.dp),
                colors = if (up) ButtonDefaults.buttonColors(containerColor = Bad) else ButtonDefaults.buttonColors(),
            ) { Text(if (up) "Отключить" else "Подключить") }
            if (s.summary == null) Text("Сначала добавьте конфиг клиента из панели.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    s.summary?.let { c ->
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Конфиг", fontWeight = FontWeight.SemiBold)
                Text("Адрес в туннеле: ${c.address}")
                Text("Сервер: ${c.endpoint}")
                Text(if (c.fullTunnel) "Режим: весь трафик через дом" else "Режим: только домашняя сеть (${c.allowed})")
                c.dns?.let { Text("DNS: $it") }
                Text("Ключ хранится только в защищённом хранилище этого телефона и нигде не показывается.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(if (s.summary == null) "Добавить конфиг" else "Заменить конфиг", fontWeight = FontWeight.SemiBold)
            Text("В панели: Удалённый доступ → клиент → QR-код или файл .conf.", fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onScan, enabled = !up) { Text("QR-код") }
                OutlinedButton(onClick = onFile, enabled = !up) { Text("Файл") }
                OutlinedButton(onClick = onPaste, enabled = !up) { Text("Из буфера") }
            }
            if (up) Text("Чтобы заменить конфиг, сначала отключите туннель.", fontSize = 12.sp)
            if (s.summary != null) TextButton(onClick = { confirmDelete = true }, enabled = !up) { Text("Удалить конфиг", color = Bad) }
        }
    }
    if (confirmDelete) AlertDialog(
        onDismissRequest = { confirmDelete = false },
        title = { Text("Удалить конфиг?") },
        text = { Text("Ключ будет стёрт с телефона. Чтобы подключиться снова, нужен будет новый QR-код или файл из панели.") },
        confirmButton = { TextButton(onClick = { confirmDelete = false; vm.deleteConfig() }) { Text("Удалить", color = Bad) } },
        dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Отмена") } },
    )
}

// ---------------------------------------------------------------- Потери

@Composable
private fun LossTab(s: UiState, vm: MainViewModel) {
    val l = s.loss
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Потери пакетов", fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            Text(
                "Телефон шлёт на мини-ПК пронумерованные пакеты (${s.pps} в секунду) и по ответам считает, " +
                    "где они теряются: по дороге к дому или на обратном пути. Это потери внутри туннеля, " +
                    "на участке «телефон — интернет — ваш роутер».",
                fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = vm::toggleMonitor) { Text(if (s.monitoring) "Остановить" else "Запустить") }
                OutlinedButton(onClick = vm::resetMonitor, enabled = s.monitoring) { Text("Сбросить счётчики") }
            }
            if (s.conn != WgController.State.UP && !s.monitoring) Text("Включите туннель на вкладке «Туннель».", fontSize = 12.sp)
        }
    }
    if (l == null || l.sent == 0L) return
    if (l.silenceMs < 0 && l.sent > 40) Warning("Ответов пока нет. Проверьте, что на мини-ПК запущен эхо-сервис (install-wg-probe.sh).")
    else if (l.silenceMs > 3_000) Warning("Нет ответов уже ${l.silenceMs / 1000} с: связь с домом пропала.")

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("За последнюю минуту", fontWeight = FontWeight.SemiBold)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Big("Всего", l.windowLossPct)
                Big("К дому ↑", l.windowUpPct)
                Big("От дома ↓", l.windowDownPct)
            }
        }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("С начала замера", fontWeight = FontWeight.SemiBold)
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Big("Всего", l.lossPct)
                Big("К дому ↑", l.upPct)
                Big("От дома ↓", l.downPct)
            }
            Text("Отправлено ${l.sent}, получено ответов ${l.received}")
            Text("Потеряно: ${l.lostTotal} (к дому ${l.lostUp}, от дома ${l.lostDown}" + (if (l.lostUnknown > 0) ", не определено ${l.lostUnknown}" else "") + ")")
            if (l.lostUnknown > 0) Text("«Не определено» — пакеты без ответа, направление выяснится, когда придёт следующий ответ.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Задержка (минута)", fontWeight = FontWeight.SemiBold)
            Text("Средняя ${ms(l.rttAvgMs)}, 95% пакетов быстрее ${ms(l.rttP95Ms)}")
            Text("Минимум ${ms(l.rttMinMs)}, максимум ${ms(l.rttMaxMs)}")
            Text("Джиттер ${ms(l.jitterMs)}")
        }
    }
    SettingsCard(s, vm)
}

@Composable
private fun SettingsCard(s: UiState, vm: MainViewModel) {
    var host by remember(s.probeHost) { mutableStateOf(s.probeHost) }
    var pps by remember(s.pps) { mutableStateOf(s.pps.toString()) }
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Настройки замера", fontWeight = FontWeight.SemiBold)
            OutlinedTextField(host, { host = it }, label = { Text("Адрес эхо-сервиса") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                pps, { pps = it.filter(Char::isDigit).take(2) }, label = { Text("Пакетов в секунду (5–50)") }, singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.fillMaxWidth(),
            )
            Text("Больше пакетов — точнее, но больше трафика: 20 в секунду ≈ 9 МБ в час.", fontSize = 12.sp)
            Button(onClick = { vm.setProbeHost(host); pps.toIntOrNull()?.let(vm::setPps) }) { Text("Сохранить") }
            Text("Изменения применятся при следующем запуске счётчика.", fontSize = 12.sp)
        }
    }
}

// ---------------------------------------------------------------- Скорость

@Composable
private fun SpeedTab(s: UiState, vm: MainViewModel) {
    val sp = s.speed
    val busy = sp.running != null
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Спидтест через туннель", fontSize = 20.sp, fontWeight = FontWeight.SemiBold)
            Text(
                "«До дома» — скорость между телефоном и мини-ПК: показывает туннель и ваш домашний канал. " +
                    "«Интернет» — скачивание с публичного сервера через дом: то, что реально получает телефон.",
                fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (busy) {
                Text("${sp.running!!.title}…", fontWeight = FontWeight.SemiBold)
                Text(mbps(sp.liveMbps), fontSize = 36.sp, fontWeight = FontWeight.Bold)
                OutlinedButton(onClick = vm::cancelSpeed) { Text("Остановить") }
            } else {
                Button(onClick = { vm.runSpeed(SpeedKind.entries) }, modifier = Modifier.fillMaxWidth()) { Text("Запустить все тесты (≈40 секунд)") }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.runSpeed(listOf(SpeedKind.HOME_DOWN, SpeedKind.HOME_UP)) }) { Text("До дома") }
                    OutlinedButton(onClick = { vm.runSpeed(listOf(SpeedKind.WEB_DOWN, SpeedKind.WEB_UP)) }) { Text("Интернет") }
                }
            }
            if (s.conn != WgController.State.UP) Text("Включите туннель на вкладке «Туннель».", fontSize = 12.sp)
            sp.error?.let { Text(it, color = Bad) }
        }
    }
    if (s.summary?.fullTunnel == false) Warning("У этого клиента режим «только домашняя сеть»: тест «Интернет» пойдёт мимо туннеля и покажет скорость вашего обычного интернета.")
    if (sp.results.isNotEmpty()) Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("Результаты", fontWeight = FontWeight.SemiBold)
            SpeedKind.entries.forEach { k ->
                sp.results[k]?.let { r -> ResultRow(k.title, r) }
            }
            sp.exitPoint?.let { Text("Выход в интернет: $it", fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            Text("4 параллельных потока по 8 секунд, первая секунда на разгон не учитывается.", fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun ResultRow(title: String, r: SpeedResult) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
        Text(title)
        Text(mbps(r.mbps), fontWeight = FontWeight.Bold, fontSize = 18.sp)
    }
}

// ---------------------------------------------------------------- общее

@Composable
private fun Warning(text: String) {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(containerColor = Warn.copy(alpha = 0.18f))) {
        Text(text, Modifier.padding(12.dp), fontSize = 13.sp)
    }
}

@Composable
private fun Big(label: String, pct: Double) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(String.format(Locale.getDefault(), "%.2f%%", pct), fontSize = 24.sp, fontWeight = FontWeight.Bold,
            color = if (pct < 0.5) Good else if (pct < 2.0) Warn else Bad)
        Text(label, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.height(2.dp))
    }
}

private fun ms(v: Double) = String.format(Locale.getDefault(), "%.1f мс", v)
private fun mbps(v: Double) = String.format(Locale.getDefault(), "%.1f Мбит/с", v)
private fun bytes(n: Long): String = when {
    n >= 1L shl 30 -> String.format(Locale.getDefault(), "%.2f ГБ", n / (1L shl 30).toDouble())
    n >= 1L shl 20 -> String.format(Locale.getDefault(), "%.1f МБ", n / (1L shl 20).toDouble())
    n >= 1L shl 10 -> String.format(Locale.getDefault(), "%.0f КБ", n / 1024.0)
    else -> "$n Б"
}
