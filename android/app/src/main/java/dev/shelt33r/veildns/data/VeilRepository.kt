package dev.shelt33r.veildns.data

import android.content.Context
import dev.shelt33r.veildns.vpn.DohDotClient
import dev.shelt33r.veildns.vpn.NativeDnsCore
import dev.shelt33r.veildns.vpn.WarpClient
import dev.shelt33r.veildns.vpn.WarpCredentialStore
import dev.shelt33r.veildns.vpn.WarpCredentials
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.net.HttpURLConnection
import java.net.URL

class VeilRepository private constructor(private val appContext: Context) {
    private val prefs = appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val rulesDir = File(appContext.filesDir, "adblock_lists").apply { mkdirs() }
    private val aiCategoriesDir = File(appContext.filesDir, "ai_categories").apply { mkdirs() }

    private val initScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val core by lazy { NativeDnsCore(2048) }
    private val warpCredStore by lazy { WarpCredentialStore(appContext) }

    private val _config = MutableStateFlow(loadPersistedConfig())
    val config: StateFlow<VeilConfig> = _config.asStateFlow()

    private val _vpnActive = MutableStateFlow(false)
    val vpnActive: StateFlow<Boolean> = _vpnActive.asStateFlow()

    private val _warpStatus = MutableStateFlow(WarpStatus())
    val warpStatus: StateFlow<WarpStatus> = _warpStatus.asStateFlow()

    private val _stats = MutableStateFlow(DnsStats())
    val stats: StateFlow<DnsStats> = _stats.asStateFlow()

    private val _logs = MutableStateFlow<List<DnsLogEntry>>(emptyList())
    val logs: StateFlow<List<DnsLogEntry>> = _logs.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    // Populated strictly on-demand when the user taps "Ping Servers".
    // Value: positive ms for reachable, -1L for unreachable.
    private val _serverLatencies = MutableStateFlow<Map<String, Long>>(emptyMap())
    val serverLatencies: StateFlow<Map<String, Long>> = _serverLatencies.asStateFlow()

    private val aiUpdatedFile = File(aiCategoriesDir, "last_updated.txt")
    private val _aiLastUpdated = MutableStateFlow(runCatching { if (aiUpdatedFile.exists()) aiUpdatedFile.readText().trim() else "" }.getOrDefault(""))
    val aiLastUpdated: StateFlow<String> = _aiLastUpdated.asStateFlow()

    init {
        initScope.launch {
            applyConfigToCore(_config.value)
            refreshTelemetry()
        }
    }

    fun setVpnActive(active: Boolean) {
        _vpnActive.value = active
        if (!active) {
            _warpStatus.value = WarpStatus(state = WarpConnectionState.OFF)
        }
        refreshTelemetry()
    }

    fun setWarpStatus(status: WarpStatus) {
        _warpStatus.value = status
    }

    suspend fun ensureWarpCredentials(forceRegenerate: Boolean = false): Result<WarpCredentials> =
        withContext(Dispatchers.IO) {
            if (!forceRegenerate) {
                warpCredStore.load()?.let { return@withContext Result.success(it) }
            }
            WarpClient.registerNewAccount().onSuccess { creds ->
                warpCredStore.save(creds)
            }
        }

    suspend fun regenerateWarpCredentials(): Result<WarpCredentials> =
        ensureWarpCredentials(forceRegenerate = true)

    suspend fun searchRulesOffMain(
        listType: Int,
        query: String,
        offset: Int,
        limit: Int
    ): Pair<Int, List<String>> = withContext(Dispatchers.Default) {
        core.searchRules(listType, query, offset, limit)
    }

    fun showBanner(message: String) {
        _statusBanner.value = message
    }

    fun clearBanner() {
        _statusBanner.value = null
    }

    fun updateConfig(transform: (VeilConfig) -> VeilConfig) {
        val updated = transform(_config.value)
        _config.value = updated
        initScope.launch {
            persistConfig(updated)
            applyConfigToCore(updated)
            refreshTelemetry()
        }
    }

    fun applyImportedConfig(raw: String): Result<Unit> {
        val parsed = ConfigCodec.decode(raw)
        return parsed.map { cfg ->
            _config.value = cfg
            initScope.launch {
                persistConfig(cfg)
                applyConfigToCore(cfg)
                refreshTelemetry()
            }
        }
    }

    fun exportConfigBase64(): String = ConfigCodec.encodeBase64(_config.value)

    fun exportConfigJson(): String = ConfigCodec.toJsonString(_config.value)

    fun addQuickRule(listType: Int, domain: String) {
        val clean = domain.trim().lowercase().removeSuffix(".")
        if (clean.isEmpty()) return
        core.addQuickRule(listType, clean)
        updateConfig { cfg ->
            when (listType) {
                NativeDnsCore.LIST_WHITELIST ->
                    cfg.copy(whitelistDomains = (cfg.whitelistDomains + clean).distinct())
                NativeDnsCore.LIST_AI ->
                    cfg.copy(aiDomains = (cfg.aiDomains + clean).distinct())
                NativeDnsCore.LIST_ADBLOCK ->
                    cfg.copy(customAdBlockRules = (cfg.customAdBlockRules + clean).distinct())
                else -> cfg
            }
        }
    }

    fun clearCache() {
        core.clearCache()
        refreshTelemetry()
    }

    fun clearLogs() {
        core.clearLogs()
        refreshTelemetry()
    }

    fun refreshTelemetry(includeLogs: Boolean = false) {
        _stats.value = core.getStats()
        if (!_config.value.loggingEnabled) {
            _logs.value = emptyList()
        } else if (includeLogs) {
            _logs.value = core.getRecentLogs(100)
        }
    }

    suspend fun downloadEnabledAiCategories(): Int = withContext(Dispatchers.IO) {
        var totalAdded = 0
        val categories = _config.value.aiCategories.filter { it.enabled }
        for (cat in categories) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(cat.url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 8000
                    readTimeout = 12000
                    setRequestProperty("User-Agent", "VeilDNS/1.0")
                }
                if (conn.responseCode in 200..299) {
                    val text = conn.inputStream.bufferedReader().use { it.readText() }
                    File(aiCategoriesDir, "${cat.id}.txt").writeText(text)
                    totalAdded += text.lineSequence().count {
                        val t = it.trim()
                        t.isNotEmpty() && !t.startsWith("#") && !t.startsWith("include:")
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
            } finally {
                conn?.disconnect()
            }
        }
        val stamp = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US).format(java.util.Date())
        runCatching { aiUpdatedFile.writeText(stamp) }
        _aiLastUpdated.value = stamp
        applyConfigToCore(_config.value)
        refreshTelemetry()
        totalAdded
    }

    suspend fun downloadEnabledAdBlockLists(): Int = withContext(Dispatchers.IO) {
        var totalAdded = 0
        val lists = _config.value.adBlockLists.filter { it.enabled }
        for (src in lists) {
            var conn: HttpURLConnection? = null
            try {
                conn = (URL(src.url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 8000
                    readTimeout = 12000
                    setRequestProperty("User-Agent", "VeilDNS/1.0")
                }
                if (conn.responseCode in 200..299) {
                    val text = conn.inputStream.bufferedReader().use { it.readText() }
                    File(rulesDir, "${src.id}.txt").writeText(text)
                    totalAdded += text.lineSequence().count { it.isNotBlank() && !it.startsWith("#") && !it.startsWith("!") }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Throwable) {
            } finally {
                conn?.disconnect()
            }
        }
        applyConfigToCore(_config.value)
        refreshTelemetry()
        totalAdded
    }

    suspend fun runDiagnostics(): DiagnosticResult = withContext(Dispatchers.IO) {
        val cfg = _config.value
        DohDotClient.diagnose(cfg.activeAiUpstream(), cfg.tlsFragmentEnabled, cfg.tlsFragmentSize)
    }

    suspend fun runPortTests(): List<PortTestResult> = withContext(Dispatchers.IO) {
        val cfg = _config.value
        DohDotClient.testPorts(cfg.activeAiUpstream())
    }

    fun testDomainRule(rawDomain: String, qtype: Int = 1): String {
        val clean = rawDomain.trim().lowercase().trimEnd('.')
        if (clean.isEmpty()) return "INVALID"
        val cfg = _config.value
        fun matchesSuffix(list: List<String>): Boolean = list.any { rule ->
            val r = rule.trim().lowercase()
            r.isNotEmpty() && !r.startsWith("#") && (clean == r || clean.endsWith(".$r"))
        }
        if (matchesSuffix(cfg.whitelistDomains)) return "WHITELIST -> DEFAULT"
        if (cfg.adBlockEnabled && matchesSuffix(cfg.customAdBlockRules)) return "ADBLOCK -> BLOCK"
        if (cfg.aiSplitEnabled && matchesSuffix(cfg.aiDomains)) {
            if (cfg.antiLeakEnabled && (qtype == 28 || qtype == 64 || qtype == 65 || qtype == 255)) {
                return "AI SPLIT -> ANTI-LEAK"
            }
            return "AI SPLIT -> AI UPSTREAM"
        }
        return "DEFAULT UPSTREAM"
    }

    suspend fun pingAllServers() = withContext(Dispatchers.IO) {
        val cfg = _config.value
        val targets = VeilDefaults.AI_UPSTREAMS +
            cfg.customAiUpstream +
            VeilDefaults.DEFAULT_UPSTREAMS.filter { it.protocol != UpstreamProtocol.SYSTEM }
        val results = coroutineScope {
            targets.map { upstream ->
                async {
                    val ms = DohDotClient.pingServer(
                        upstream = upstream,
                        tlsFragmentEnabled = cfg.tlsFragmentEnabled,
                        tlsFragmentSize = cfg.tlsFragmentSize
                    )
                    upstream.id to (ms ?: -1L)
                }
            }.awaitAll().toMap()
        }
        _serverLatencies.value = results
    }

    private fun applyConfigToCore(cfg: VeilConfig) {
        val warpOnly = cfg.warpEnabled && cfg.warpRoutingMode == WarpRoutingMode.WARP_ONLY
        core.setFlags(
            adBlockEnabled = cfg.adBlockEnabled,
            aiSplitEnabled = if (warpOnly) false else cfg.aiSplitEnabled,
            antiLeakEnabled = if (warpOnly) false else cfg.antiLeakEnabled,
            tlsFragmentEnabled = cfg.tlsFragmentEnabled,
            tlsFragmentSize = cfg.tlsFragmentSize
        )
        core.setLoggingEnabled(cfg.loggingEnabled)
        val combinedAiText = buildString {
            append(cfg.aiDomains.joinToString("\n"))
            cfg.aiCategories.filter { it.enabled }.forEach { cat ->
                val builtin = VeilDefaults.BUILTIN_CATEGORY_DOMAINS[cat.id]
                if (builtin != null) {
                    append('\n')
                    append(builtin.joinToString("\n"))
                } else {
                    val file = File(aiCategoriesDir, "${cat.id}.txt")
                    if (file.exists() && file.length() > 0L) {
                        runCatching {
                            append('\n')
                            append(file.readText())
                        }
                    }
                }
            }
        }
        core.setAiDomainsText(combinedAiText)
        core.setWhitelistText(cfg.whitelistDomains.joinToString("\n"))

        core.clearAdBlock()
        core.addAdBlockRulesText(VeilDefaults.BASELINE_ADBLOCK_RULES)
        if (cfg.customAdBlockRules.isNotEmpty()) {
            core.addAdBlockRulesText(cfg.customAdBlockRules.joinToString("\n"))
        }
        cfg.adBlockLists.filter { it.enabled }.forEach { src ->
            val file = File(rulesDir, "${src.id}.txt")
            if (file.exists() && file.length() > 0L) {
                runCatching { core.addAdBlockRulesText(file.readText()) }
            }
        }
        core.finalizeAdBlock()
    }

    private fun persistConfig(cfg: VeilConfig) {
        prefs.edit().putString(KEY_CONFIG_JSON, ConfigCodec.toJsonString(cfg)).apply()
    }

    private fun loadPersistedConfig(): VeilConfig {
        val raw = prefs.getString(KEY_CONFIG_JSON, null) ?: return VeilConfig()
        return runCatching { ConfigCodec.fromJsonString(raw) }.getOrDefault(VeilConfig())
    }

    companion object {
        private const val PREFS_NAME = "veildns_prefs"
        private const val KEY_CONFIG_JSON = "config_json"

        @Volatile
        private var instance: VeilRepository? = null

        fun get(context: Context): VeilRepository =
            instance ?: synchronized(this) {
                instance ?: VeilRepository(context.applicationContext).also { instance = it }
            }
    }
}
