package dev.shelt33r.veildns.ui.screens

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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.shelt33r.veildns.data.VeilDefaults
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.VeilColors
import dev.shelt33r.veildns.ui.theme.veilCard
import kotlinx.coroutines.launch

@Composable
fun DomainsScreen(repository: VeilRepository) {
    val s = LocalStrings.current
    val config by repository.config.collectAsState()
    val latencies by repository.serverLatencies.collectAsState()
    val scope = rememberCoroutineScope()

    var aiDomainsText by remember(config.aiDomains) { mutableStateOf(config.aiDomains.joinToString("\n")) }
    var whitelistText by remember(config.whitelistDomains) { mutableStateOf(config.whitelistDomains.joinToString("\n")) }
    var customAdRulesText by remember(config.customAdBlockRules) { mutableStateOf(config.customAdBlockRules.joinToString("\n")) }
    var aiBootstrapIp by remember(config.customAiUpstream.bootstrapIp) { mutableStateOf(config.customAiUpstream.bootstrapIp) }
    var aiEndpoint by remember(config.customAiUpstream.endpoint) { mutableStateOf(config.customAiUpstream.endpoint) }
    var aiPortText by remember(config.customAiUpstream.port) { mutableStateOf(config.customAiUpstream.port.toString()) }
    var isUpdating by remember { mutableStateOf(false) }
    var isUpdatingAi by remember { mutableStateOf(false) }
    var isPinging by remember { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text(
                text = s.tabDomains,
                color = Color.White,
                fontSize = 26.sp,
                fontWeight = FontWeight.Bold
            )
        }

        // AI DNS server picker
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
                    Text(s.aiServerTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                    Text(
                        text = if (isPinging) s.pingChecking else s.btnPingServers,
                        color = Color.White,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier
                            .clip(RoundedCornerShape(8.dp))
                            .background(if (isPinging) VeilColors.ElevatedSurface else VeilColors.AiBlue)
                            .clickable(enabled = !isPinging) {
                                isPinging = true
                                scope.launch {
                                    repository.pingAllServers()
                                    isPinging = false
                                }
                            }
                            .padding(horizontal = 10.dp, vertical = 5.dp)
                    )
                }
                (VeilDefaults.AI_UPSTREAMS + config.customAiUpstream).forEach { upstream ->
                    val pingMs = latencies[upstream.id]
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable {
                                repository.updateConfig { it.copy(aiUpstreamId = upstream.id) }
                            }
                            .padding(vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = config.aiUpstreamId == upstream.id,
                            onClick = { repository.updateConfig { it.copy(aiUpstreamId = upstream.id) } },
                            colors = RadioButtonDefaults.colors(selectedColor = VeilColors.Accent)
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(upstream.name, color = Color.White, fontSize = 14.sp)
                            Text(upstream.endpoint, style = VeilColors.TechMonoStyle, maxLines = 1)
                        }
                        if (pingMs != null) {
                            LatencyBadge(pingMs)
                        }
                    }
                }
                if (config.aiUpstreamId == "custom_ai") {
                    OutlinedTextField(
                        value = aiEndpoint,
                        onValueChange = { aiEndpoint = it },
                        label = { Text("DoH URL / DoT Host") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = aiBootstrapIp,
                            onValueChange = { aiBootstrapIp = it },
                            label = { Text(s.bootstrapIpLabel) },
                            modifier = Modifier.weight(1f),
                            singleLine = true
                        )
                        OutlinedTextField(
                            value = aiPortText,
                            onValueChange = { aiPortText = it.filter(Char::isDigit) },
                            label = { Text(s.portLabel) },
                            modifier = Modifier.weight(0.6f),
                            singleLine = true
                        )
                    }
                }
            }
        }

        // Default DNS server picker
        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(s.defaultServerTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                VeilDefaults.DEFAULT_UPSTREAMS.forEach { upstream ->
                    val pingMs = latencies[upstream.id]
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(10.dp))
                            .clickable {
                                repository.updateConfig { it.copy(defaultUpstreamId = upstream.id) }
                            }
                            .padding(vertical = 2.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RadioButton(
                            selected = config.defaultUpstreamId == upstream.id,
                            onClick = { repository.updateConfig { it.copy(defaultUpstreamId = upstream.id) } },
                            colors = RadioButtonDefaults.colors(selectedColor = VeilColors.AiBlue)
                        )
                        Text(upstream.name, color = Color.White, fontSize = 14.sp, modifier = Modifier.weight(1f))
                        if (pingMs != null) {
                            LatencyBadge(pingMs)
                        }
                    }
                }
            }
        }

        // AI Domains editor
        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(s.aiDomainsTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                OutlinedTextField(
                    value = aiDomainsText,
                    onValueChange = { aiDomainsText = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 5,
                    maxLines = 10
                )
                Text(s.whitelistTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                OutlinedTextField(
                    value = whitelistText,
                    onValueChange = { whitelistText = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 5
                )
                Text(s.customRulesTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                OutlinedTextField(
                    value = customAdRulesText,
                    onValueChange = { customAdRulesText = it },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 2,
                    maxLines = 5
                )
                Button(
                    onClick = {
                        repository.updateConfig { cfg ->
                            cfg.copy(
                                aiDomains = aiDomainsText.lines().map { it.trim() }.filter { it.isNotEmpty() },
                                whitelistDomains = whitelistText.lines().map { it.trim() }.filter { it.isNotEmpty() },
                                customAdBlockRules = customAdRulesText.lines().map { it.trim() }.filter { it.isNotEmpty() },
                                customAiUpstream = cfg.customAiUpstream.copy(
                                    endpoint = aiEndpoint.trim(),
                                    bootstrapIp = aiBootstrapIp.trim(),
                                    port = aiPortText.toIntOrNull()?.coerceIn(1, 65535) ?: 443
                                )
                            )
                        }
                        repository.showBanner(s.rulesSavedBanner)
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.Accent)
                ) {
                    Text(s.saveRules, fontWeight = FontWeight.Bold)
                }
            }
        }

        // AI Categories (v2fly/domain-list-community)
        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(s.aiCategoriesTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                config.aiCategories.forEach { cat ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                repository.updateConfig { cfg ->
                                    cfg.copy(aiCategories = cfg.aiCategories.map {
                                        if (it.id == cat.id) it.copy(enabled = !it.enabled) else it
                                    })
                                }
                            },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = cat.enabled,
                            onCheckedChange = { checked ->
                                repository.updateConfig { cfg ->
                                    cfg.copy(aiCategories = cfg.aiCategories.map {
                                        if (it.id == cat.id) it.copy(enabled = checked) else it
                                    })
                                }
                            },
                            colors = CheckboxDefaults.colors(checkedColor = VeilColors.AiBlue)
                        )
                        Column {
                            Text(cat.name, color = Color.White, fontSize = 14.sp)
                            Text("v2fly/${cat.id}", style = VeilColors.TechMonoStyle, maxLines = 1)
                        }
                    }
                }
                Button(
                    enabled = !isUpdatingAi,
                    onClick = {
                        isUpdatingAi = true
                        scope.launch {
                            val count = repository.downloadEnabledAiCategories()
                            isUpdatingAi = false
                            repository.showBanner("${s.updateAiCategories}: $count")
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.AiBlue)
                ) {
                    Text(if (isUpdatingAi) "..." else s.updateAiCategories, color = Color.White, fontWeight = FontWeight.Bold)
                }
            }
        }

        // AdBlock Lists
        item {
            Column(
                modifier = Modifier.fillMaxWidth().veilCard(16.dp).padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(s.adblockListsTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                config.adBlockLists.forEach { src ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                repository.updateConfig { cfg ->
                                    cfg.copy(adBlockLists = cfg.adBlockLists.map {
                                        if (it.id == src.id) it.copy(enabled = !it.enabled) else it
                                    })
                                }
                            },
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Checkbox(
                            checked = src.enabled,
                            onCheckedChange = { checked ->
                                repository.updateConfig { cfg ->
                                    cfg.copy(adBlockLists = cfg.adBlockLists.map {
                                        if (it.id == src.id) it.copy(enabled = checked) else it
                                    })
                                }
                            },
                            colors = CheckboxDefaults.colors(checkedColor = VeilColors.Accent)
                        )
                        Column {
                            Text(src.name, color = Color.White, fontSize = 14.sp)
                            Text(src.url, style = VeilColors.TechMonoStyle, maxLines = 1)
                        }
                    }
                }
                Button(
                    enabled = !isUpdating,
                    onClick = {
                        isUpdating = true
                        scope.launch {
                            val count = repository.downloadEnabledAdBlockLists()
                            isUpdating = false
                            repository.showBanner("${s.updateLists}: $count")
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.ElevatedSurface)
                ) {
                    Text(if (isUpdating) "..." else s.updateLists, color = Color.White)
                }
            }
        }
    }
}

@Composable
private fun LatencyBadge(pingMs: Long) {
    val (label, color) = when {
        pingMs < 0L -> "ERR" to VeilColors.Accent
        pingMs < 250L -> "${pingMs} ms" to VeilColors.ActiveGreen
        pingMs < 600L -> "${pingMs} ms" to VeilColors.WarningAmber
        else -> "${pingMs} ms" to VeilColors.Accent
    }
    Text(
        text = label,
        style = VeilColors.TechMonoStyle.copy(color = color, fontWeight = FontWeight.Bold),
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.14f))
            .padding(horizontal = 7.dp, vertical = 3.dp)
    )
}
