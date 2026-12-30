package dev.shelt33r.veildns.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.zIndex
import dev.shelt33r.veildns.data.VeilDefaults
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.vpn.NativeDnsCore
import dev.shelt33r.veildns.ui.theme.LocalOledMode
import dev.shelt33r.veildns.ui.theme.LocalStrings
import dev.shelt33r.veildns.ui.theme.VeilColors
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val CardCornerRadius = 16.dp
private val CardTopShape = RoundedCornerShape(topStart = CardCornerRadius, topEnd = CardCornerRadius)
private val CardBottomShape = RoundedCornerShape(bottomStart = CardCornerRadius, bottomEnd = CardCornerRadius)
private val CardSingleShape = RoundedCornerShape(CardCornerRadius)
private val RowClipShape = RoundedCornerShape(10.dp)
private val EditorBoxShape = RoundedCornerShape(10.dp)
private val PingBtnShape = RoundedCornerShape(8.dp)
private val BadgeShape = RoundedCornerShape(6.dp)
private val SegmentedShape = RoundedCornerShape(12.dp)
private val SegmentedPillShape = RoundedCornerShape(9.dp)
private val EditorTextStyle = TextStyle(
    color = Color.White,
    fontSize = 12.sp,
    fontFamily = FontFamily.Monospace,
    lineHeight = 17.sp
)
private val EditorCursorBrush = SolidColor(VeilColors.Accent)
private val EditorBorderColor = Color.White.copy(alpha = 0.12f)
private val OledStrokeWidth = 0.75.dp

private val BadgeGreenStyle = VeilColors.TechMonoStyle.copy(color = VeilColors.ActiveGreen, fontWeight = FontWeight.Bold)
private val BadgeAmberStyle = VeilColors.TechMonoStyle.copy(color = VeilColors.WarningAmber, fontWeight = FontWeight.Bold)
private val BadgeAccentStyle = VeilColors.TechMonoStyle.copy(color = VeilColors.Accent, fontWeight = FontWeight.Bold)
private val BadgeGreenBg = VeilColors.ActiveGreen.copy(alpha = 0.14f)
private val BadgeAmberBg = VeilColors.WarningAmber.copy(alpha = 0.14f)
private val BadgeAccentBg = VeilColors.Accent.copy(alpha = 0.14f)

private enum class CardSegment { TOP, MIDDLE, BOTTOM, SINGLE }
private enum class DomainsSubTab { SERVERS, AI_DOMAINS, CATEGORIES }

private fun Modifier.sectionCardSegment(
    segment: CardSegment,
    surfaceColor: Color,
    oled: Boolean
): Modifier {
    val shape = when (segment) {
        CardSegment.TOP -> CardTopShape
        CardSegment.MIDDLE -> RectangleShape
        CardSegment.BOTTOM -> CardBottomShape
        CardSegment.SINGLE -> CardSingleShape
    }
    return this
        .background(surfaceColor, shape)
        .then(
            if (!oled) Modifier
            else Modifier.drawWithCache {
                val strokePx = OledStrokeWidth.toPx()
                val half = strokePx * 0.5f
                val radiusPx = CardCornerRadius.toPx()
                val stroke = Stroke(width = strokePx)
                val borderColor = VeilColors.OledBorder
                onDrawWithContent {
                    drawContent()
                    val w = size.width
                    val h = size.height
                    when (segment) {
                        CardSegment.TOP -> clipRect {
                            drawRoundRect(
                                color = borderColor,
                                topLeft = Offset(half, half),
                                size = Size(w - strokePx, h + radiusPx),
                                cornerRadius = CornerRadius(radiusPx, radiusPx),
                                style = stroke
                            )
                        }
                        CardSegment.MIDDLE -> {
                            drawLine(borderColor, Offset(half, 0f), Offset(half, h), strokeWidth = strokePx)
                            drawLine(borderColor, Offset(w - half, 0f), Offset(w - half, h), strokeWidth = strokePx)
                        }
                        CardSegment.BOTTOM -> clipRect {
                            drawRoundRect(
                                color = borderColor,
                                topLeft = Offset(half, -radiusPx),
                                size = Size(w - strokePx, h + radiusPx - half),
                                cornerRadius = CornerRadius(radiusPx, radiusPx),
                                style = stroke
                            )
                        }
                        CardSegment.SINGLE -> {
                            drawRoundRect(
                                color = borderColor,
                                topLeft = Offset(half, half),
                                size = Size(w - strokePx, h - strokePx),
                                cornerRadius = CornerRadius(radiusPx, radiusPx),
                                style = stroke
                            )
                        }
                    }
                }
            }
        )
}

@Composable
fun DomainsScreen(repository: VeilRepository) {
    val s = LocalStrings.current
    val oled = LocalOledMode.current
    val surfaceColor = VeilColors.CardSurface
    val editorBg = VeilColors.ElevatedSurface
    val config by repository.config.collectAsState()
    val latencies by repository.serverLatencies.collectAsState()
    val scope = rememberCoroutineScope()

    var selectedSubTab by remember { mutableStateOf(DomainsSubTab.SERVERS) }
    var visitedSubTabs by remember { mutableStateOf(setOf(DomainsSubTab.SERVERS)) }

    LaunchedEffect(selectedSubTab) {
        if (selectedSubTab !in visitedSubTabs) {
            visitedSubTabs = visitedSubTabs + selectedSubTab
        }
    }

    val accentRadioColors = RadioButtonDefaults.colors(selectedColor = VeilColors.Accent)
    val aiRadioColors = RadioButtonDefaults.colors(selectedColor = VeilColors.AiBlue)
    val aiCheckboxColors = CheckboxDefaults.colors(checkedColor = VeilColors.AiBlue)
    val accentCheckboxColors = CheckboxDefaults.colors(checkedColor = VeilColors.Accent)

    Column(modifier = Modifier.fillMaxSize()) {
        Text(
            text = s.tabDomains,
            color = Color.White,
            fontSize = 26.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp, bottom = 10.dp)
        )

        // Fast segmented sub-tab switcher (Servers / AI Domains / Categories)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp)
                .padding(bottom = 10.dp)
                .background(surfaceColor, SegmentedShape)
                .border(if (oled) OledStrokeWidth else 0.dp, VeilColors.OledBorder, SegmentedShape)
                .padding(4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            SubTabChip(
                label = s.domainsTabServers,
                selected = selectedSubTab == DomainsSubTab.SERVERS,
                modifier = Modifier.weight(1f),
                onClick = { selectedSubTab = DomainsSubTab.SERVERS }
            )
            SubTabChip(
                label = s.domainsTabAiDomains,
                selected = selectedSubTab == DomainsSubTab.AI_DOMAINS,
                modifier = Modifier.weight(1f),
                onClick = { selectedSubTab = DomainsSubTab.AI_DOMAINS }
            )
            SubTabChip(
                label = s.domainsTabCategories,
                selected = selectedSubTab == DomainsSubTab.CATEGORIES,
                modifier = Modifier.weight(1f),
                onClick = { selectedSubTab = DomainsSubTab.CATEGORIES }
            )
        }

        // Lazy tab mount & preserve scroll state without disposing on tab switch
        Box(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (DomainsSubTab.SERVERS in visitedSubTabs) {
                val active = selectedSubTab == DomainsSubTab.SERVERS
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .zIndex(if (active) 1f else 0f)
                        .graphicsLayer {
                            alpha = if (active) 1f else 0f
                            translationX = if (active) 0f else 10_000f
                        }
                ) {
                    ServersSubTab(
                        repository = repository,
                        config = config,
                        latencies = latencies,
                        surfaceColor = surfaceColor,
                        editorBg = editorBg,
                        oled = oled,
                        accentRadioColors = accentRadioColors,
                        aiRadioColors = aiRadioColors,
                        scope = scope
                    )
                }
            }

            if (DomainsSubTab.AI_DOMAINS in visitedSubTabs) {
                val active = selectedSubTab == DomainsSubTab.AI_DOMAINS
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .zIndex(if (active) 1f else 0f)
                        .graphicsLayer {
                            alpha = if (active) 1f else 0f
                            translationX = if (active) 0f else 10_000f
                        }
                ) {
                    AiDomainsSubTab(
                        repository = repository,
                        config = config,
                        surfaceColor = surfaceColor,
                        editorBg = editorBg,
                        oled = oled
                    )
                }
            }

            if (DomainsSubTab.CATEGORIES in visitedSubTabs) {
                val active = selectedSubTab == DomainsSubTab.CATEGORIES
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .zIndex(if (active) 1f else 0f)
                        .graphicsLayer {
                            alpha = if (active) 1f else 0f
                            translationX = if (active) 0f else 10_000f
                        }
                ) {
                    CategoriesSubTab(
                        repository = repository,
                        config = config,
                        surfaceColor = surfaceColor,
                        editorBg = editorBg,
                        oled = oled,
                        aiCheckboxColors = aiCheckboxColors,
                        accentCheckboxColors = accentCheckboxColors,
                        scope = scope
                    )
                }
            }
        }
    }
}

@Composable
private fun SubTabChip(
    label: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val bgColor = if (selected) VeilColors.AiBlue else Color.Transparent
    val textColor = if (selected) Color.White else Color.White.copy(alpha = 0.7f)
    Box(
        modifier = modifier
            .clip(SegmentedPillShape)
            .background(bgColor)
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(vertical = 8.dp, horizontal = 6.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = textColor,
            fontSize = 12.sp,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            maxLines = 1
        )
    }
}

@Composable
private fun ServersSubTab(
    repository: VeilRepository,
    config: dev.shelt33r.veildns.data.VeilConfig,
    latencies: Map<String, Long>,
    surfaceColor: Color,
    editorBg: Color,
    oled: Boolean,
    accentRadioColors: androidx.compose.material3.RadioButtonColors,
    aiRadioColors: androidx.compose.material3.RadioButtonColors,
    scope: kotlinx.coroutines.CoroutineScope
) {
    val s = LocalStrings.current
    val listState = rememberLazyListState()
    var aiBootstrapIp by remember(config.customAiUpstream.bootstrapIp) { mutableStateOf(config.customAiUpstream.bootstrapIp) }
    var aiEndpoint by remember(config.customAiUpstream.endpoint) { mutableStateOf(config.customAiUpstream.endpoint) }
    var aiPortText by remember(config.customAiUpstream.port) { mutableStateOf(config.customAiUpstream.port.toString()) }
    var isPinging by remember { mutableStateOf(false) }

    val aiUpstreams = remember(config.customAiUpstream) {
        VeilDefaults.AI_UPSTREAMS + config.customAiUpstream
    }
    val showCustomAiFields = config.aiUpstreamId == "custom_ai"

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.Top
    ) {
        item(key = "ai_server_header", contentType = "section_header") {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.TOP, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 6.dp),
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
                        .clip(PingBtnShape)
                        .background(if (isPinging) editorBg else VeilColors.AiBlue)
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
        }

        itemsIndexed(
            items = aiUpstreams,
            key = { _, upstream -> "ai_${upstream.id}" },
            contentType = { _, _ -> "ai_upstream" }
        ) { index, upstream ->
            val isLast = index == aiUpstreams.lastIndex && !showCustomAiFields
            val segment = if (isLast) CardSegment.BOTTOM else CardSegment.MIDDLE
            AiUpstreamRow(
                name = upstream.name,
                endpoint = upstream.endpoint,
                selected = config.aiUpstreamId == upstream.id,
                pingMs = latencies[upstream.id],
                segment = segment,
                surfaceColor = surfaceColor,
                oled = oled,
                isLast = isLast,
                radioColors = accentRadioColors,
                onSelect = {
                    repository.updateConfig { it.copy(aiUpstreamId = upstream.id) }
                }
            )
        }

        if (showCustomAiFields) {
            item(key = "custom_ai_fields", contentType = "custom_ai_fields") {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .sectionCardSegment(CardSegment.BOTTOM, surfaceColor, oled)
                        .padding(start = 14.dp, end = 14.dp, top = 6.dp, bottom = 14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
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
                    Button(
                        onClick = {
                            repository.updateConfig { cfg ->
                                cfg.copy(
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
        }

        item(key = "gap_1", contentType = "gap") { Spacer(Modifier.height(14.dp)) }

        item(key = "default_server_header", contentType = "section_header") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.TOP, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 4.dp)
            ) {
                Text(s.defaultServerTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
        }

        itemsIndexed(
            items = VeilDefaults.DEFAULT_UPSTREAMS,
            key = { _, upstream -> "def_${upstream.id}" },
            contentType = { _, _ -> "default_upstream" }
        ) { index, upstream ->
            val isLast = index == VeilDefaults.DEFAULT_UPSTREAMS.lastIndex
            DefaultUpstreamRow(
                name = upstream.name,
                selected = config.defaultUpstreamId == upstream.id,
                pingMs = latencies[upstream.id],
                segment = if (isLast) CardSegment.BOTTOM else CardSegment.MIDDLE,
                surfaceColor = surfaceColor,
                oled = oled,
                isLast = isLast,
                radioColors = aiRadioColors,
                onSelect = {
                    repository.updateConfig { it.copy(defaultUpstreamId = upstream.id) }
                }
            )
        }
    }
}

@Composable
private fun AiDomainsSubTab(
    repository: VeilRepository,
    config: dev.shelt33r.veildns.data.VeilConfig,
    surfaceColor: Color,
    editorBg: Color,
    oled: Boolean
) {
    val s = LocalStrings.current
    val listState = rememberLazyListState()
    var aiDomainsText by remember { mutableStateOf("") }
    var whitelistText by remember { mutableStateOf("") }
    var customAdRulesText by remember { mutableStateOf("") }
    var searchQuery by remember { mutableStateOf("") }
    var filteredAiDomains by remember { mutableStateOf<List<String>>(emptyList()) }

    // Offload list -> text formatting to Dispatchers.Default
    LaunchedEffect(config.aiDomains) {
        aiDomainsText = withContext(Dispatchers.Default) { config.aiDomains.joinToString("\n") }
    }
    LaunchedEffect(config.whitelistDomains) {
        whitelistText = withContext(Dispatchers.Default) { config.whitelistDomains.joinToString("\n") }
    }
    LaunchedEffect(config.customAdBlockRules) {
        customAdRulesText = withContext(Dispatchers.Default) { config.customAdBlockRules.joinToString("\n") }
    }

    // Debounced search filtering via C++17 DnsCore index on Dispatchers.Default
    LaunchedEffect(searchQuery, config.aiDomains) {
        delay(180L)
        val q = searchQuery.trim().lowercase()
        filteredAiDomains = if (q.isEmpty()) {
            emptyList()
        } else {
            val (_, nativeMatches) = repository.searchRulesOffMain(
                listType = NativeDnsCore.LIST_AI,
                query = q,
                offset = 0,
                limit = 60
            )
            if (nativeMatches.isNotEmpty()) nativeMatches
            else withContext(Dispatchers.Default) {
                config.aiDomains.filter { it.lowercase().contains(q) }.take(60)
            }
        }
    }

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.Top
    ) {
        item(key = "domain_search", contentType = "search") {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text(s.searchDomainsHint) },
                modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp),
                singleLine = true
            )
        }

        if (searchQuery.isNotBlank()) {
            itemsIndexed(
                items = filteredAiDomains,
                key = { idx, d -> "match_${idx}_$d" },
                contentType = { _, _ -> "domain_match" }
            ) { _, domain ->
                Text(
                    text = domain,
                    style = EditorTextStyle,
                    modifier = Modifier
                        .fillMaxWidth()
                        .sectionCardSegment(CardSegment.MIDDLE, surfaceColor, oled)
                        .padding(horizontal = 14.dp, vertical = 8.dp)
                )
            }
            item(key = "search_gap", contentType = "gap") { Spacer(Modifier.height(10.dp)) }
        }

        item(key = "editor_ai", contentType = "domain_editor") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.TOP, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(s.aiDomainsTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                VeilDomainTextBox(
                    value = aiDomainsText,
                    onValueChange = { aiDomainsText = it },
                    backgroundColor = editorBg,
                    minLines = 6,
                    maxLines = 12
                )
            }
        }

        item(key = "editor_whitelist", contentType = "domain_editor") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.MIDDLE, surfaceColor, oled)
                    .padding(horizontal = 14.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(s.whitelistTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                VeilDomainTextBox(
                    value = whitelistText,
                    onValueChange = { whitelistText = it },
                    backgroundColor = editorBg,
                    minLines = 2,
                    maxLines = 5
                )
            }
        }

        item(key = "editor_custom_ad", contentType = "domain_editor") {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.MIDDLE, surfaceColor, oled)
                    .padding(horizontal = 14.dp, vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(s.customRulesTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                VeilDomainTextBox(
                    value = customAdRulesText,
                    onValueChange = { customAdRulesText = it },
                    backgroundColor = editorBg,
                    minLines = 2,
                    maxLines = 5
                )
            }
        }

        item(key = "editor_save", contentType = "section_button") {
            val scope = rememberCoroutineScope()
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.BOTTOM, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 8.dp, bottom = 14.dp)
            ) {
                Button(
                    onClick = {
                        val aiRaw = aiDomainsText
                        val whiteRaw = whitelistText
                        val adRaw = customAdRulesText
                        scope.launch {
                            val (aiList, whiteList, adList) = withContext(Dispatchers.Default) {
                                Triple(
                                    aiRaw.lines().map { it.trim() }.filter { it.isNotEmpty() },
                                    whiteRaw.lines().map { it.trim() }.filter { it.isNotEmpty() },
                                    adRaw.lines().map { it.trim() }.filter { it.isNotEmpty() }
                                )
                            }
                            repository.updateConfig { cfg ->
                                cfg.copy(
                                    aiDomains = aiList,
                                    whitelistDomains = whiteList,
                                    customAdBlockRules = adList
                                )
                            }
                            repository.showBanner(s.rulesSavedBanner)
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = VeilColors.Accent)
                ) {
                    Text(s.saveRules, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun CategoriesSubTab(
    repository: VeilRepository,
    config: dev.shelt33r.veildns.data.VeilConfig,
    surfaceColor: Color,
    editorBg: Color,
    oled: Boolean,
    aiCheckboxColors: androidx.compose.material3.CheckboxColors,
    accentCheckboxColors: androidx.compose.material3.CheckboxColors,
    scope: kotlinx.coroutines.CoroutineScope
) {
    val s = LocalStrings.current
    val listState = rememberLazyListState()
    var isUpdating by remember { mutableStateOf(false) }
    var isUpdatingAi by remember { mutableStateOf(false) }

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 104.dp),
        verticalArrangement = Arrangement.Top
    ) {
        item(key = "ai_cat_header", contentType = "section_header") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.TOP, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 4.dp)
            ) {
                Text(s.aiCategoriesTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
        }

        items(
            items = config.aiCategories,
            key = { cat -> "cat_${cat.id}" },
            contentType = { "ai_category" }
        ) { cat ->
            AiCategoryRow(
                id = cat.id,
                name = cat.name,
                checked = cat.enabled,
                surfaceColor = surfaceColor,
                oled = oled,
                checkboxColors = aiCheckboxColors,
                onToggle = { checked ->
                    repository.updateConfig { cfg ->
                        cfg.copy(aiCategories = cfg.aiCategories.map {
                            if (it.id == cat.id) it.copy(enabled = checked) else it
                        })
                    }
                }
            )
        }

        item(key = "ai_cat_update", contentType = "section_button") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.BOTTOM, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 6.dp, bottom = 14.dp)
            ) {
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

        item(key = "gap_4", contentType = "gap") { Spacer(Modifier.height(14.dp)) }

        item(key = "adblock_header", contentType = "section_header") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.TOP, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 14.dp, bottom = 6.dp)
            ) {
                Text(s.adblockListsTitle, color = Color.White, fontWeight = FontWeight.Bold, fontSize = 15.sp)
            }
        }

        items(
            items = config.adBlockLists,
            key = { src -> "ad_${src.id}" },
            contentType = { "adblock_list" }
        ) { src ->
            AdBlockListRow(
                name = src.name,
                url = src.url,
                checked = src.enabled,
                surfaceColor = surfaceColor,
                oled = oled,
                checkboxColors = accentCheckboxColors,
                onToggle = { checked ->
                    repository.updateConfig { cfg ->
                        cfg.copy(adBlockLists = cfg.adBlockLists.map {
                            if (it.id == src.id) it.copy(enabled = checked) else it
                        })
                    }
                }
            )
        }

        item(key = "adblock_update", contentType = "section_button") {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .sectionCardSegment(CardSegment.BOTTOM, surfaceColor, oled)
                    .padding(start = 14.dp, end = 14.dp, top = 8.dp, bottom = 14.dp)
            ) {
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
                    colors = ButtonDefaults.buttonColors(containerColor = editorBg)
                ) {
                    Text(if (isUpdating) "..." else s.updateLists, color = Color.White)
                }
            }
        }
    }
}

@Composable
private fun AiUpstreamRow(
    name: String,
    endpoint: String,
    selected: Boolean,
    pingMs: Long?,
    segment: CardSegment,
    surfaceColor: Color,
    oled: Boolean,
    isLast: Boolean,
    radioColors: androidx.compose.material3.RadioButtonColors,
    onSelect: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .sectionCardSegment(segment, surfaceColor, oled)
            .padding(
                start = 4.dp,
                end = 14.dp,
                top = 2.dp,
                bottom = if (isLast) 10.dp else 2.dp
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RowClipShape)
                .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
                .padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                colors = radioColors
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(name, color = Color.White, fontSize = 14.sp)
                Text(endpoint, style = VeilColors.TechMonoStyle, maxLines = 1)
            }
            if (pingMs != null) {
                LatencyBadge(pingMs)
            }
        }
    }
}

@Composable
private fun DefaultUpstreamRow(
    name: String,
    selected: Boolean,
    pingMs: Long?,
    segment: CardSegment,
    surfaceColor: Color,
    oled: Boolean,
    isLast: Boolean,
    radioColors: androidx.compose.material3.RadioButtonColors,
    onSelect: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .sectionCardSegment(segment, surfaceColor, oled)
            .padding(
                start = 4.dp,
                end = 14.dp,
                top = 2.dp,
                bottom = if (isLast) 10.dp else 2.dp
            )
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RowClipShape)
                .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
                .padding(horizontal = 10.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            RadioButton(
                selected = selected,
                onClick = null,
                colors = radioColors
            )
            Text(name, color = Color.White, fontSize = 14.sp, modifier = Modifier.weight(1f))
            if (pingMs != null) {
                LatencyBadge(pingMs)
            }
        }
    }
}

@Composable
private fun AiCategoryRow(
    id: String,
    name: String,
    checked: Boolean,
    surfaceColor: Color,
    oled: Boolean,
    checkboxColors: androidx.compose.material3.CheckboxColors,
    onToggle: (Boolean) -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .sectionCardSegment(CardSegment.MIDDLE, surfaceColor, oled)
            .padding(start = 4.dp, end = 14.dp, top = 2.dp, bottom = 2.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RowClipShape)
                .toggleable(value = checked, role = Role.Checkbox, onValueChange = onToggle)
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Checkbox(
                checked = checked,
                onCheckedChange = null,
                colors = checkboxColors
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(name, color = Color.White, fontSize = 14.sp)
                Text("v2fly/$id", style = VeilColors.TechMonoStyle, maxLines = 1)
            }
        }
    }
}

@Composable
private fun AdBlockListRow(
    name: String,
    url: String,
    checked: Boolean,
    surfaceColor: Color,
    oled: Boolean,
    checkboxColors: androidx.compose.material3.CheckboxColors,
    onToggle: (Boolean) -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .sectionCardSegment(CardSegment.MIDDLE, surfaceColor, oled)
            .padding(start = 4.dp, end = 14.dp, top = 2.dp, bottom = 2.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RowClipShape)
                .toggleable(value = checked, role = Role.Checkbox, onValueChange = onToggle)
                .padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Checkbox(
                checked = checked,
                onCheckedChange = null,
                colors = checkboxColors
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(name, color = Color.White, fontSize = 14.sp)
                Text(url, style = VeilColors.TechMonoStyle, maxLines = 1)
            }
        }
    }
}

@Composable
private fun VeilDomainTextBox(
    value: String,
    onValueChange: (String) -> Unit,
    backgroundColor: Color,
    minLines: Int,
    maxLines: Int
) {
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        textStyle = EditorTextStyle,
        cursorBrush = EditorCursorBrush,
        minLines = minLines,
        maxLines = maxLines,
        modifier = Modifier
            .fillMaxWidth()
            .clip(EditorBoxShape)
            .background(backgroundColor, EditorBoxShape)
            .border(0.75.dp, EditorBorderColor, EditorBoxShape)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    )
}

@Composable
private fun LatencyBadge(pingMs: Long) {
    val label: String
    val style: TextStyle
    val bg: Color
    when {
        pingMs < 0L -> {
            label = "ERR"
            style = BadgeAccentStyle
            bg = BadgeAccentBg
        }
        pingMs < 250L -> {
            label = "$pingMs ms"
            style = BadgeGreenStyle
            bg = BadgeGreenBg
        }
        pingMs < 600L -> {
            label = "$pingMs ms"
            style = BadgeAmberStyle
            bg = BadgeAmberBg
        }
        else -> {
            label = "$pingMs ms"
            style = BadgeAccentStyle
            bg = BadgeAccentBg
        }
    }
    Text(
        text = label,
        style = style,
        modifier = Modifier
            .clip(BadgeShape)
            .background(bg)
            .padding(horizontal = 7.dp, vertical = 3.dp)
    )
}
