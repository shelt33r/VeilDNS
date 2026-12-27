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
            val config by repository.config.collectAsState()
            val strings = veilStringsFor(config.language)

            CompositionLocalProvider(
                LocalOledMode provides config.oledMode,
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
            startService(stopIntent)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                vpnPermissionLauncher.launch(prepare)
            } else {
                startVpnService()
            }
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, VeilVpnService::class.java).apply {
            action = VeilVpnService.ACTION_START
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }
}
