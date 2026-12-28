package dev.shelt33r.veildns.vpn

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import dev.shelt33r.veildns.data.VeilRepository

class VeilTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        updateTileState()
    }

    override fun onClick() {
        super.onClick()
        val repo = VeilRepository.get(this)
        try {
            if (repo.vpnActive.value) {
                val stopIntent = Intent(this, VeilVpnService::class.java).apply {
                    action = VeilVpnService.ACTION_STOP
                }
                startService(stopIntent)
                updateTileState(false)
            } else {
                val prepare = VpnService.prepare(this)
                if (prepare != null) {
                    val launchIntent = Intent(prepare).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                        val pi = PendingIntent.getActivity(
                            this,
                            0,
                            launchIntent,
                            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
                        )
                        startActivityAndCollapse(pi)
                    } else {
                        @Suppress("DEPRECATION")
                        startActivityAndCollapse(launchIntent)
                    }
                } else {
                    val startIntent = Intent(this, VeilVpnService::class.java).apply {
                        action = VeilVpnService.ACTION_START
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(startIntent)
                    } else {
                        startService(startIntent)
                    }
                    updateTileState(true)
                }
            }
        } catch (_: Exception) {
            updateTileState(repo.vpnActive.value)
        }
    }

    private fun updateTileState(active: Boolean = VeilRepository.get(this).vpnActive.value) {
        runCatching {
            val tile = qsTile ?: return
            tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
            tile.label = "VeilDNS"
            tile.updateTile()
        }
    }
}
