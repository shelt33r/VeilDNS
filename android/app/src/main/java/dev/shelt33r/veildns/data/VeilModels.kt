package dev.shelt33r.veildns.data

enum class UpstreamProtocol(val id: String) {
    DOH("doh"),
    DOT("dot"),
    SYSTEM("system");

    companion object {
        fun fromId(id: String): UpstreamProtocol = entries.firstOrNull { it.id.equals(id, true) } ?: DOH
    }
}

data class DnsUpstream(
    val id: String,
    val name: String,
    val protocol: UpstreamProtocol,
    val endpoint: String,
    val bootstrapIp: String = "",
    val port: Int = 443,
    val isCustom: Boolean = false
)

data class AdBlockListSource(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = false
)

data class AiCategorySource(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = false
)

data class VeilConfig(
    val version: Int = 1,
    val language: String = "ru",
    val oledMode: Boolean = false,
    val adBlockEnabled: Boolean = true,
    val aiSplitEnabled: Boolean = true,
    val antiLeakEnabled: Boolean = true,
    val tlsFragmentEnabled: Boolean = true,
    val tlsFragmentSize: Int = 3,
    val loggingEnabled: Boolean = true,
    val aiUpstreamId: String = "comss",
    val customAiUpstream: DnsUpstream = DnsUpstream(
        id = "custom_ai",
        name = "Custom AI DNS",
        protocol = UpstreamProtocol.DOH,
        endpoint = "https://dns.comss.one/dns-query",
        bootstrapIp = "",
        port = 443,
        isCustom = true
    ),
    val defaultUpstreamId: String = "cloudflare",
    val customDefaultUpstream: DnsUpstream = DnsUpstream(
        id = "custom_default",
        name = "Custom Default DNS",
        protocol = UpstreamProtocol.DOH,
        endpoint = "https://cloudflare-dns.com/dns-query",
        bootstrapIp = "1.1.1.1",
        port = 443,
        isCustom = true
    ),
    val aiDomains: List<String> = VeilDefaults.DEFAULT_AI_DOMAINS,
    val aiCategories: List<AiCategorySource> = VeilDefaults.DEFAULT_AI_CATEGORIES,
    val whitelistDomains: List<String> = emptyList(),
    val customAdBlockRules: List<String> = emptyList(),
    val adBlockLists: List<AdBlockListSource> = VeilDefaults.DEFAULT_ADBLOCK_LISTS,
    val excludedPackages: Set<String> = emptySet()
) {
    fun activeAiUpstream(): DnsUpstream =
        if (aiUpstreamId == "custom_ai") customAiUpstream
        else VeilDefaults.AI_UPSTREAMS.firstOrNull { it.id == aiUpstreamId } ?: VeilDefaults.AI_UPSTREAMS.first()

    fun activeDefaultUpstream(): DnsUpstream =
        if (defaultUpstreamId == "custom_default") customDefaultUpstream
        else VeilDefaults.DEFAULT_UPSTREAMS.firstOrNull { it.id == defaultUpstreamId } ?: VeilDefaults.DEFAULT_UPSTREAMS.first()
}

data class DnsStats(
    val totalQueries: Long = 0,
    val adsBlocked: Long = 0,
    val aiRouted: Long = 0,
    val antiLeakBlocked: Long = 0,
    val cacheHits: Long = 0,
    val whitelistHits: Long = 0,
    val domainCount: Long = 0,
    val aiDomainCount: Long = 0,
    val whitelistCount: Long = 0,
    val memoryBytes: Long = 0,
    val cacheEntries: Long = 0
)

enum class DnsLogAction(val code: Int) {
    DROP(0),
    FORWARD_DEFAULT(1),
    FORWARD_AI(2),
    BLOCK_AD(3),
    BLOCK_ANTILEAK(4),
    CACHE_HIT(5);

    companion object {
        fun fromCode(code: Int): DnsLogAction = entries.firstOrNull { it.code == code } ?: DROP
    }
}

data class DnsLogEntry(
    val timestampSec: Long,
    val qtype: Int,
    val action: DnsLogAction,
    val domain: String
) {
    fun qtypeLabel(): String = when (qtype) {
        1 -> "A"
        28 -> "AAAA"
        64 -> "SVCB"
        65 -> "HTTPS"
        5 -> "CNAME"
        16 -> "TXT"
        else -> "T$qtype"
    }
}

data class PortTestResult(
    val port: Int,
    val host: String,
    val reachable: Boolean,
    val latencyMs: Long
)

data class DiagnosticResult(
    val ok: Boolean,
    val summary: String,
    val latencyMs: Long
)
