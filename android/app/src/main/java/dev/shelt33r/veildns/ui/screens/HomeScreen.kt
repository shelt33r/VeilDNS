package dev.shelt33r.veildns.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import dev.shelt33r.veildns.ui.icons.AppIcons
import androidx.compose.material3.Icon
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import android.content.Intent
import androidx.compose.ui.platform.LocalContext
import dev.shelt33r.veildns.data.VeilDefaults
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.data.WarpConnectionState
import dev.shelt33r.veildns.data.WarpRoutingMode
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.VeilColors
import dev.shelt33r.veildns.ui.theme.veilCard
import dev.shelt33r.veildns.vpn.VeilVpnService

@Composable
fun HomeScreen(
    repository: VeilRepository,
    onToggleVpn: () -> Unit
) {
    val s = LocalStrings.current
    val context = LocalContext.current
    val config by repository.config.collectAsState()
    val vpnActive by repository.vpnActive.collectAsState()
    val stats by repository.stats.collectAsState()
    val warpStatus by repository.warpStatus.collectAsState()

    val ramMb = stats.memoryBytes.toDouble() / (1024.0 * 1024.0)

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "VeilDNS",
                    color = Color.White,
                    fontSize = 26.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${s.ramUsageLabel}: ${"%.1f".format(ramMb)} MB",
                    style = VeilColors.TechMonoStyle
                )
            }
        }

        // Power Card
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .veilCard(20.dp)
                    .padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                val ringColor = if (vpnActive) VeilColors.ActiveGreen else VeilColors.Accent
                Box(
                    modifier = Modifier
                        .size(84.dp)
                        .clip(CircleShape)
                        .background(ringColor.copy(alpha = 0.16f))
                        .clickable { onToggleVpn() },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = AppIcons.Shield,
                        contentDescription = null,
                        tint = ringColor,
                        modifier = Modifier.size(40.dp)
                    )
                }

                Text(
                    text = if (vpnActive) s.statusActive else s.statusStopped,
                    color = Color.White,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${VeilDefaults.TUNNEL_DNS_IP} • ${config.activeAiUpstream().name}",
                    style = VeilColors.TechMonoStyle
                )

                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(50))
                        .background(ringColor)
                        .clickable { onToggleVpn() }
                        .padding(horizontal = 32.dp, vertical = 12.dp)
                ) {
                    Text(
                        text = if (vpnActive) s.btnStop else s.btnStart,
                        color = Color.White,
                        fontWeight = FontWeight.Bold,
                        fontSize = 15.sp
                    )
                }
            }
        }

        // Cloudflare WARP (optional WireGuard congestion bypass)
        item(key = "warp_card") {
            val statusColor = when (warpStatus.state) {
                WarpConnectionState.CONNECTED -> VeilColors.ActiveGreen
                WarpConnectionState.CONNECTING -> VeilColors.WarningAmber
                WarpConnectionState.ERROR -> VeilColors.Accent
                WarpConnectionState.OFF -> VeilColors.SecondaryText
            }
            val statusLabel = when (warpStatus.state) {
                WarpConnectionState.CONNECTED -> {
                    val modeTag = when (config.warpRoutingMode) {
                        WarpRoutingMode.GLOBAL -> "Global"
                        WarpRoutingMode.WARP_ONLY -> "WARP Only"
                        WarpRoutingMode.SPLIT -> "Split"
                    }
                    "${s.warpStatusConnected} • $modeTag"
                }
                WarpConnectionState.CONNECTING -> s.warpStatusConnecting
                WarpConnectionState.ERROR -> "${s.warpStatusError}: ${warpStatus.error.ifBlank { "WARP" }}"
                WarpConnectionState.OFF -> s.warpStatusOff
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .veilCard(16.dp)
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = s.warpCardTitle,
                            color = Color.White,
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            text = statusLabel,
                            style = VeilColors.TechMonoStyle.copy(color = statusColor)
                        )
                    }
                    if (warpStatus.state == WarpConnectionState.CONNECTED && warpStatus.colo.isNotBlank()) {
                        Text(
                            text = warpStatus.colo,
                            style = VeilColors.TechMonoStyle.copy(
                                color = VeilColors.ActiveGreen,
                                fontWeight = FontWeight.Bold
                            ),
                            modifier = Modifier
                                .padding(end = 8.dp)
                                .clip(RoundedCornerShape(6.dp))
                                .background(VeilColors.ActiveGreen.copy(alpha = 0.14f))
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                    Switch(
                        checked = config.warpEnabled,
                        onCheckedChange = { enabled ->
                            repository.updateConfig { it.copy(warpEnabled = enabled) }
                            if (vpnActive) {
                                val reconf = Intent(context, VeilVpnService::class.java).apply {
                                    action = VeilVpnService.ACTION_RECONFIGURE
                                }
                                runCatching { context.startService(reconf) }
                            }
                        },
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = VeilColors.AiBlue
                        )
                    )
                }
            }
        }

        // Counters (tabular numbers)
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                StatCard(s.statAdsBlocked, stats.adsBlocked.toString(), VeilColors.Accent, Modifier.weight(1f))
                StatCard(s.statAiRouted, stats.aiRouted.toString(), VeilColors.AiBlue, Modifier.weight(1f))
            }
        }
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                StatCard(s.statAntiLeak, stats.antiLeakBlocked.toString(), VeilColors.WarningAmber, Modifier.weight(1f))
                StatCard(s.statCacheHits, stats.cacheHits.toString(), VeilColors.ActiveGreen, Modifier.weight(1f))
            }
        }

        // Quick Toggles
        item {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .veilCard(16.dp)
                    .padding(horizontal = 16.dp, vertical = 12.dp)
            ) {
                Text(
                    text = s.quickControls,
                    color = VeilColors.SecondaryText,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(bottom = 6.dp)
                )
                QuickToggleRow(
                    title = s.toggleAdBlock,
                    checked = config.adBlockEnabled,
                    onChange = { checked -> repository.updateConfig { it.copy(adBlockEnabled = checked) } }
                )
                QuickToggleRow(
                    title = s.toggleAiSplit,
                    checked = config.aiSplitEnabled,
                    onChange = { checked -> repository.updateConfig { it.copy(aiSplitEnabled = checked) } }
                )
                QuickToggleRow(
                    title = s.toggleAntiLeak,
                    checked = config.antiLeakEnabled,
                    onChange = { checked -> repository.updateConfig { it.copy(antiLeakEnabled = checked) } }
                )
                QuickToggleRow(
                    title = "${s.toggleClientHello} (${config.tlsFragmentSize} B)",
                    checked = config.tlsFragmentEnabled,
                    onChange = { checked -> repository.updateConfig { it.copy(tlsFragmentEnabled = checked) } }
                )
            }
        }
    }
}

@Composable
private fun StatCard(label: String, value: String, accent: Color, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .veilCard(16.dp)
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        Text(text = label, color = VeilColors.SecondaryText, fontSize = 12.sp)
        Text(text = value, style = VeilColors.TechNumberStyle.copy(color = accent))
    }
}

@Composable
private fun QuickToggleRow(title: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = title, color = Color.White, fontSize = 15.sp, fontWeight = FontWeight.Medium)
        Switch(
            checked = checked,
            onCheckedChange = onChange,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = VeilColors.Accent
            )
        )
    }
}
