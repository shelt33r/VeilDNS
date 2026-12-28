package dev.shelt33r.veildns

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.ui.screens.RootScreen
import dev.shelt33r.veildns.ui.theme.LocalOledMode
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.VeilTheme
import dev.shelt33r.veildns.ui.theme.veilStringsFor
import dev.shelt33r.veildns.vpn.VeilVpnService

class MainActivity : ComponentActivity() {
    private lateinit var repository: VeilRepository

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpnService()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        repository = VeilRepository.get(this)

        setContent {
            val themeStateFlow = remember {
                repository.config.map { it.language to it.oledMode }.distinctUntilChanged()
            }
            val themeState by themeStateFlow.collectAsState(
                initial = repository.config.value.language to repository.config.value.oledMode
            )
            val language = themeState.first
            val oledMode = themeState.second
            val strings = remember(language) { veilStringsFor(language) }

            CompositionLocalProvider(
                LocalOledMode provides oledMode,
                LocalStrings provides strings
            ) {
                VeilTheme {
                    RootScreen(
                        repository = repository,
                        onToggleVpn = { toggleVpn() }
                    )
                }
            }
        }
    }

    private fun toggleVpn() {
        if (repository.vpnActive.value) {
            val stopIntent = Intent(this, VeilVpnService::class.java).apply {
                action = VeilVpnService.ACTION_STOP
            }
            runCatching { startService(stopIntent) }
        } else {
            runCatching {
                val prepare = VpnService.prepare(this)
                if (prepare != null) {
                    vpnPermissionLauncher.launch(prepare)
                } else {
                    startVpnService()
                }
            }
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, VeilVpnService::class.java).apply {
            action = VeilVpnService.ACTION_START
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }
        }
    }
}
