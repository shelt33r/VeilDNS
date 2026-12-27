package dev.shelt33r.veildns.vpn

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
        if (repo.vpnActive.value) {
            val stopIntent = Intent(this, VeilVpnService::class.java).apply {
                action = VeilVpnService.ACTION_STOP
            }
            startService(stopIntent)
            updateTileState(false)
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                startActivityAndCollapse(Intent(prepare).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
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
    }

    private fun updateTileState(active: Boolean = VeilRepository.get(this).vpnActive.value) {
        val tile = qsTile ?: return
        tile.state = if (active) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "VeilDNS"
        tile.updateTile()
    }
}
