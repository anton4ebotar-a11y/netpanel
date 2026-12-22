package ru.netpanel.wg

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.net.VpnService
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val state by vm.ui.collectAsStateWithLifecycle()

            val vpnPermission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
                if (r.resultCode == Activity.RESULT_OK) vm.connect()
            }
            val qr = rememberLauncherForActivityResult(ScanContract()) { r ->
                r.contents?.let { vm.importConfig(it) }
            }
            val file = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
                if (uri != null) vm.importConfig(readSmallText(uri))
            }

            AppUi(
                state = state,
                onToggleTunnel = {
                    if (state.conn == WgController.State.DOWN) {
                        val intent = VpnService.prepare(this)
                        if (intent == null) vm.connect() else vpnPermission.launch(intent)
                    } else vm.disconnect()
                },
                onScanQr = {
                    qr.launch(
                        ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            .setPrompt("Наведите на QR-код клиента из панели")
                            .setBeepEnabled(false).setOrientationLocked(false)
                    )
                },
                onPickFile = { file.launch(arrayOf("*/*")) },
                onPaste = {
                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    val text = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this)?.toString()
                    if (text.isNullOrBlank()) vm.importConfig("") else vm.importConfig(text)
                },
                vm = vm,
            )
        }
    }

    override fun onStart() { super.onStart(); vm.setVisible(true) }
    override fun onStop() { vm.setVisible(false); super.onStop() }

    /** Конфиг — это короткий текст; больше 64 КБ — точно не он. */
    private fun readSmallText(uri: Uri): String {
        val limit = 65_536
        contentResolver.openInputStream(uri).use { input ->
            if (input == null) return ""
            val out = java.io.ByteArrayOutputStream()
            val buf = ByteArray(8192)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                out.write(buf, 0, n)
                if (out.size() > limit) return ""
            }
            return String(out.toByteArray(), Charsets.UTF_8)
        }
    }
}
