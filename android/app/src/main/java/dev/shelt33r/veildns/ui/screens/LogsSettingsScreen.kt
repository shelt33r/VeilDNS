package dev.shelt33r.veildns.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.shelt33r.veildns.data.DnsLogAction
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.data.WarpRoutingMode
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.VeilColors
import dev.shelt33r.veildns.ui.theme.veilCard
import dev.shelt33r.veildns.vpn.NativeDnsCore
import dev.shelt33r.veildns.vpn.VeilVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import androidx.compose.runtime.LaunchedEffect

@Composable
fun LogsSettingsScreen(repository: VeilRepository) {
    val s = LocalStrings.current
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val config by repository.config.collectAsState()
    val vpnActive by repository.vpnActive.collectAsState()
    val warpStatus by repository.warpStatus.collectAsState()
    val logs by repository.logs.collectAsState()

    var diagText by remember { mutableStateOf<String?>(null) }
    var showSplitApps by remember { mutableStateOf(false) }
    var installedApps by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    var isRegeneratingWarp by remember { mutableStateOf(false) }

    LaunchedEffect(showSplitApps) {
        if (!showSplitApps) {
            installedApps = emptyList()
        } else {
            installedApps = withContext(Dispatchers.Default) {
                val pm = context.packageManager
                val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                pm.queryIntentActivities(intent, 0)
                    .map { it.activityInfo.packageName to it.loadLabel(pm).toString() }
                    .distinctBy { it.first }
                    .sortedBy { it.second.lowercase() }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Text(
                text = s.tabLogs,
                color = Color.White,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold
            )
        }

        // Actions & Diagnostics
        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(s.actionsTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            scope.launch {
                                val res = repository.runDiagnostics()
                                diagText = "${res.summary} • ${res.latencyMs} ms"
                            }
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = VeilColors.AiBlue)
                    ) { Text(s.btnCheck, fontSize = 12.sp, maxLines = 1) }

                    Button(
                        onClick = {
                            scope.launch {
                                val results = repository.runPortTests()
                                diagText = results.joinToString("  |  ") {
                                    ":${it.port} ${if (it.reachable) "OK" else "FAIL"} (${it.latencyMs}ms)"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = VeilColors.ElevatedSurface)
                    ) { Text(s.btnPortTest, fontSize = 12.sp, maxLines = 1, color = Color.White) }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    Button(
                        onClick = {
                            repository.clearCache()
                            repository.showBanner(s.cacheClearedBanner)
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = VeilColors.ElevatedSurface)
                    ) { Text(s.btnClearCache, fontSize = 12.sp, maxLines = 1, color = Color.White) }

                    Button(
                        onClick = {
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("VeilDNS Config", repository.exportConfigBase64()))
                            repository.showBanner(s.copiedBanner)
                        },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = VeilColors.Accent)
                    ) { Text(s.btnCopyConfig, fontSize = 11.sp, maxLines = 1) }
                }

                Button(
                    onClick = {
                        val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val text = cb.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        val res = repository.applyImportedConfig(text)
                        repository.showBanner(if (res.isSuccess) s.pastedBanner else s.invalidConfigBanner)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.ElevatedSurface)
                ) { Text(s.btnPasteConfig, color = Color.White) }

                diagText?.let {
                    Text(text = it, style = VeilColors.TechMonoStyle, color = VeilColors.ActiveGreen)
                }
            }
        }

        // Settings
        item(key = "warp_settings") {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(s.warpModeTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                    Text(s.warpMtuLabel, style = VeilColors.TechMonoStyle.copy(color = VeilColors.AiBlue))
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    listOf(
                        WarpRoutingMode.SPLIT to s.warpModeSplit,
                        WarpRoutingMode.GLOBAL to s.warpModeGlobal,
                        WarpRoutingMode.WARP_ONLY to s.warpModeOnly
                    ).forEach { (mode, label) ->
                        val selected = config.warpRoutingMode == mode
                        Text(
                            text = label,
                            color = Color.White,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (selected) VeilColors.AiBlue else VeilColors.ElevatedSurface)
                                .clickable {
                                    repository.updateConfig { it.copy(warpRoutingMode = mode) }
                                    if (vpnActive && config.warpEnabled) {
                                        val reconf = Intent(context, VeilVpnService::class.java).apply {
                                            action = VeilVpnService.ACTION_RECONFIGURE
                                        }
                                        runCatching { context.startService(reconf) }
                                    }
                                }
                                .padding(horizontal = 10.dp, vertical = 8.dp)
                        )
                    }
                }
                if (warpStatus.endpoint.isNotBlank() || warpStatus.colo.isNotBlank()) {
                    Text(
                        text = buildString {
                            if (warpStatus.colo.isNotBlank()) append("${s.warpColoPrefix}: ${warpStatus.colo}")
                            if (warpStatus.endpoint.isNotBlank()) {
                                if (isNotEmpty()) append(" • ")
                                append(warpStatus.endpoint)
                            }
                        },
                        style = VeilColors.TechMonoStyle
                    )
                }
                Button(
                    onClick = {
                        if (isRegeneratingWarp) return@Button
                        isRegeneratingWarp = true
                        scope.launch {
                            val res = repository.regenerateWarpCredentials()
                            isRegeneratingWarp = false
                            repository.showBanner(
                                if (res.isSuccess) s.warpKeysRegenerated
                                else "${s.warpStatusError}: ${res.exceptionOrNull()?.message.orEmpty()}"
                            )
                            if (res.isSuccess && vpnActive && config.warpEnabled) {
                                val reconf = Intent(context, VeilVpnService::class.java).apply {
                                    action = VeilVpnService.ACTION_RECONFIGURE
                                }
                                runCatching { context.startService(reconf) }
                            }
                        }
                    },
                    enabled = !isRegeneratingWarp,
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.ElevatedSurface)
                ) {
                    Text(s.warpRegenerateKeys, color = Color.White, fontSize = 12.sp)
                }
            }
        }

        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(s.oledModeTitle, color = Color.White, fontSize = 14.sp)
                    Switch(
                        checked = config.oledMode,
                        onCheckedChange = { v -> repository.updateConfig { it.copy(oledMode = v) } },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = VeilColors.Accent)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(s.loggingEnabledTitle, color = Color.White, fontSize = 14.sp)
                    Switch(
                        checked = config.loggingEnabled,
                        onCheckedChange = { v ->
                            repository.updateConfig { it.copy(loggingEnabled = v) }
                            if (!v) repository.clearLogs()
                        },
                        colors = SwitchDefaults.colors(checkedThumbColor = Color.White, checkedTrackColor = VeilColors.Accent)
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(s.languageTitle, color = Color.White, fontSize = 14.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf("ru" to "RU", "en" to "EN").forEach { (code, label) ->
                            val selected = config.language == code
                            Text(
                                text = label,
                                color = Color.White,
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (selected) VeilColors.Accent else VeilColors.ElevatedSurface)
                                    .clickable { repository.updateConfig { it.copy(language = code) } }
                                    .padding(horizontal = 12.dp, vertical = 6.dp)
                            )
                        }
                    }
                }
                TextButton(onClick = { showSplitApps = !showSplitApps }) {
                    Text(
                        "${s.splitTunnelTitle} (${config.excludedPackages.size})",
                        color = VeilColors.AiBlue
                    )
                }
                if (showSplitApps) {
                    installedApps.take(40).forEach { (pkg, label) ->
                        val excluded = pkg in config.excludedPackages
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = excluded,
                                onCheckedChange = { checked ->
                                    repository.updateConfig { cfg ->
                                        val next = if (checked) cfg.excludedPackages + pkg else cfg.excludedPackages - pkg
                                        cfg.copy(excludedPackages = next)
                                    }
                                    if (vpnActive) {
                                        val intent = Intent(context, VeilVpnService::class.java).apply {
                                            action = VeilVpnService.ACTION_RECONFIGURE
                                        }
                                        runCatching { context.startService(intent) }
                                    }
                                },
                                colors = CheckboxDefaults.colors(checkedColor = VeilColors.Accent)
                            )
                            Text(label, color = Color.White, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        }
                    }
                }
            }
        }

        // Live DNS Log header
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(s.liveLogTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                TextButton(onClick = { repository.clearLogs() }) {
                    Text(s.clearLogs, color = VeilColors.Accent)
                }
            }
        }

        items(
            items = logs,
            key = { entry -> "${entry.timestampSec}-${entry.domain}-${entry.qtype}-${entry.action.name}-${entry.hashCode()}" },
            contentType = { "dns_log_entry" }
        ) { entry ->
            val actionColor = when (entry.action) {
                DnsLogAction.BLOCK_AD -> VeilColors.Accent
                DnsLogAction.BLOCK_ANTILEAK -> VeilColors.WarningAmber
                DnsLogAction.FORWARD_AI -> VeilColors.AiBlue
                DnsLogAction.CACHE_HIT -> VeilColors.ActiveGreen
                else -> VeilColors.SecondaryText
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .veilCard(12.dp)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = entry.domain,
                        color = Color.White,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = "${entry.qtypeLabel()} • ${entry.action.name}",
                        style = VeilColors.TechMonoStyle.copy(color = actionColor)
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    QuickRuleChip(s.addWhitelist) {
                        repository.addQuickRule(NativeDnsCore.LIST_WHITELIST, entry.domain)
                        repository.showBanner("+ Whitelist: ${entry.domain}")
                    }
                    QuickRuleChip(s.addAi) {
                        repository.addQuickRule(NativeDnsCore.LIST_AI, entry.domain)
                        repository.showBanner("+ AI: ${entry.domain}")
                    }
                    QuickRuleChip(s.addAdblock) {
                        repository.addQuickRule(NativeDnsCore.LIST_ADBLOCK, entry.domain)
                        repository.showBanner("+ AdBlock: ${entry.domain}")
                    }
                }
            }
        }
    }
}

@Composable
private fun QuickRuleChip(label: String, onClick: () -> Unit) {
    Text(
        text = label,
        color = Color.White.copy(alpha = 0.85f),
        fontSize = 11.sp,
        fontWeight = FontWeight.Medium,
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(VeilColors.ElevatedSurface)
            .clickable(onClick = onClick)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    )
}
