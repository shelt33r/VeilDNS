import Foundation

enum UpstreamProtocol: String, Codable, CaseIterable {
    case doh
    case dot
    case system
}

struct DnsUpstream: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var protocolType: UpstreamProtocol
    var endpoint: String
    var bootstrapIp: String
    var port: Int
    var isCustom: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, endpoint, bootstrapIp, port, isCustom
        case protocolType = "protocol"
    }
}

struct AdBlockListSource: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var url: String
    var enabled: Bool
}

struct AiCategorySource: Codable, Identifiable, Equatable {
    var id: String
    var name: String
    var url: String
    var enabled: Bool
}

struct VeilStats: Codable, Equatable {
    var totalQueries: UInt64 = 0
    var adsBlocked: UInt64 = 0
    var aiRouted: UInt64 = 0
    var antiLeakBlocked: UInt64 = 0
    var cacheHits: UInt64 = 0
    var whitelistHits: UInt64 = 0
    var domainCount: UInt64 = 0
    var memoryBytes: UInt64 = 0
    var cacheEntries: UInt64 = 0
}

struct VeilLogEntry: Codable, Identifiable, Equatable {
    var id: String { "\(timestampSec)-\(domain)-\(qtype)-\(action)" }
    var timestampSec: UInt64
    var qtype: Int
    var action: Int
    var domain: String

    var qtypeLabel: String {
        switch qtype {
        case 1: return "A"
        case 28: return "AAAA"
        case 64: return "SVCB"
        case 65: return "HTTPS"
        case 255: return "ANY"
        default: return "T\(qtype)"
        }
    }

    var actionLabel: String {
        switch action {
        case 1: return "DEFAULT"
        case 2: return "AI"
        case 3: return "BLOCK"
        case 4: return "ANTILEAK"
        case 5: return "CACHE"
        default: return "DROP"
        }
    }
}

struct CustomWireGuardConfig: Codable, Equatable {
    var privateKey: String = ""
    var address: String = ""
    var publicKey: String = ""
    var presharedKey: String = ""
    var endpoint: String = ""
    var allowedIps: String = "0.0.0.0/0"
    var mtu: Int = 1280
}

struct VeilConfig: Codable, Equatable {
    var version: Int = 2
    var language: String = "ru"
    var oledMode: Bool = false
    var adBlockEnabled: Bool = true
    var aiSplitEnabled: Bool = true
    var antiLeakEnabled: Bool = true
    var tlsFragmentEnabled: Bool = true
    var tlsFragmentSize: Int = 3
    var loggingEnabled: Bool = true
    var warpEnabled: Bool = false
    var warpRoutingMode: String = "split"
    var wgProvider: String? = "warp"
    var customWireGuard: CustomWireGuardConfig? = nil
    var aiUpstreamId: String = "magicdns"
    var customAiUpstream: DnsUpstream = DnsUpstream(
        id: "custom_ai",
        name: "Custom AI DNS",
        protocolType: .doh,
        endpoint: "https://dns.magicdns.ru/dns-query",
        bootstrapIp: "217.144.190.216",
        port: 443,
        isCustom: true
    )
    var defaultUpstreamId: String = "cloudflare"
    var customDefaultUpstream: DnsUpstream = DnsUpstream(
        id: "custom_default",
        name: "Custom Default DNS",
        protocolType: .doh,
        endpoint: "https://cloudflare-dns.com/dns-query",
        bootstrapIp: "1.1.1.1",
        port: 443,
        isCustom: true
    )
    var aiDomains: [String] = VeilDefaults.defaultAiDomains
    var aiCategories: [AiCategorySource] = VeilDefaults.defaultAiCategories
    var whitelistDomains: [String] = []
    var customAdBlockRules: [String] = []
    var adBlockLists: [AdBlockListSource] = VeilDefaults.defaultAdBlockLists
    var excludedPackages: [String] = []

    func activeAiUpstream() -> DnsUpstream {
        if aiUpstreamId == "custom_ai" { return customAiUpstream }
        return VeilDefaults.aiUpstreams.first { $0.id == aiUpstreamId } ?? VeilDefaults.aiUpstreams[0]
    }

    func activeDefaultUpstream() -> DnsUpstream {
        if defaultUpstreamId == "custom_default" { return customDefaultUpstream }
        return VeilDefaults.defaultUpstreams.first { $0.id == defaultUpstreamId } ?? VeilDefaults.defaultUpstreams[0]
    }

    func encodeBase64() -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(self) else { return "" }
        return "veildns://" + data.base64EncodedString()
    }

    func migrated() -> VeilConfig {
        var copy = self
        if copy.aiUpstreamId == "comss" || copy.aiUpstreamId.isEmpty {
            copy.aiUpstreamId = "magicdns"
        }
        if copy.customAiUpstream.endpoint == "https://dns.comss.one/dns-query" ||
           copy.customAiUpstream.endpoint == "udp://100.100.100.100:53" {
            copy.customAiUpstream.protocolType = .doh
            copy.customAiUpstream.endpoint = "https://dns.magicdns.ru/dns-query"
            copy.customAiUpstream.bootstrapIp = "217.144.190.216"
            copy.customAiUpstream.port = 443
        }
        return copy
    }

    static func decode(from raw: String) -> VeilConfig? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let jsonData: Data?
        if trimmed.lowercased().hasPrefix("veildns://") {
            let b64 = String(trimmed.dropFirst("veildns://".count)).filter { !$0.isWhitespace }
            jsonData = Data(base64Encoded: b64)
        } else if trimmed.hasPrefix("{") {
            jsonData = trimmed.data(using: .utf8)
        } else {
            let b64 = trimmed.filter { !$0.isWhitespace }
            jsonData = Data(base64Encoded: b64)
        }
        guard let data = jsonData else { return nil }
        return (try? JSONDecoder().decode(VeilConfig.self, from: data))?.migrated()
    }
}

enum VeilDefaults {
    static let appGroupId = "group.dev.shelt33r.veildns"
    static let tunnelLocalIp = "10.111.111.2"
    static let tunnelDnsIp = "10.111.111.1"

    static let defaultAiDomains: [String] = [
        // Google AI / Gemini
        "gemini.google.com",
        "aistudio.google.com",
        "ai.google.dev",
        "alkalimakersuite-pa.clients6.googleapis.com",
        "generativelanguage.googleapis.com",
        "proactivebackend-pa.googleapis.com",
        "robinfrontend-pa.googleapis.com",
        "geller-pa.googleapis.com",
        "assistant-s3-pa.googleapis.com",
        "waa-pa.clients6.googleapis.com",
        "notebooklm.google.com",
        "labs.google",
        "jules.google.com",
        "deepmind.google",
        // OpenAI / ChatGPT
        "chatgpt.com",
        "openai.com",
        "oaistatic.com",
        "oaiusercontent.com",
        "sora.com",
        // Anthropic / Claude
        "claude.ai",
        "anthropic.com",
        "claudeusercontent.com",
        // xAI / Perplexity / Coding
        "grok.com",
        "x.ai",
        "perplexity.ai",
        "pplx.ai",
        "cursor.com",
        "cursor.sh",
        "copilot.microsoft.com",
        "githubcopilot.com",
        // Media GenAI
        "midjourney.com",
        "leonardo.ai",
        "ideogram.ai",
        "runwayml.com",
        "klingai.com",
        "luma.ai",
        "suno.com",
        "udio.com"
    ]

    static let aiUpstreams: [DnsUpstream] = [
        DnsUpstream(id: "magicdns", name: "MagicDNS (DoH)", protocolType: .doh, endpoint: "https://dns.magicdns.ru/dns-query", bootstrapIp: "217.144.190.216", port: 443, isCustom: false),
        DnsUpstream(id: "adguard_unfiltered", name: "AdGuard Unfiltered", protocolType: .doh, endpoint: "https://unfiltered.adguard-dns.com/dns-query", bootstrapIp: "94.140.14.140", port: 443, isCustom: false),
        DnsUpstream(id: "controld", name: "ControlD Uncensored", protocolType: .doh, endpoint: "https://freedns.controld.com/p0", bootstrapIp: "76.76.2.0", port: 443, isCustom: false),
        DnsUpstream(id: "magicinfo", name: "MagicInfo DNS", protocolType: .doh, endpoint: "https://api.magicinfo.art/dns-query", bootstrapIp: "217.144.190.216", port: 443, isCustom: false),
        DnsUpstream(id: "zombiez", name: "Zombiez DNS", protocolType: .doh, endpoint: "https://dns.zombiez.ru/dns-query", bootstrapIp: "186.243.168.31", port: 443, isCustom: false),
        DnsUpstream(id: "geohide", name: "GeoHide EU", protocolType: .doh, endpoint: "https://eu.geohide.ru/dns-query", bootstrapIp: "143.20.64.192", port: 443, isCustom: false),
        DnsUpstream(id: "geodema", name: "GeoDema DNS", protocolType: .doh, endpoint: "https://dns.geodema.love/dns-query", bootstrapIp: "2.27.169.10", port: 443, isCustom: false),
        DnsUpstream(id: "wlrus", name: "WLRus DNS", protocolType: .doh, endpoint: "https://dns.wlrus.cfd/dns-query", bootstrapIp: "95.85.240.254", port: 443, isCustom: false),
        DnsUpstream(id: "zapret", name: "Zapret.moe DNS", protocolType: .doh, endpoint: "https://dns.zapret.moe/dns-query", bootstrapIp: "172.67.164.60", port: 443, isCustom: false),
        DnsUpstream(id: "shecan", name: "Shecan Free DNS", protocolType: .doh, endpoint: "https://free.shecan.ir/dns-query", bootstrapIp: "185.51.200.2", port: 443, isCustom: false),
        DnsUpstream(id: "bezmezhau", name: "Bezmezhau DNS", protocolType: .doh, endpoint: "https://dns.bezmezhau.com/dns-query", bootstrapIp: "143.20.64.55", port: 443, isCustom: false),
        DnsUpstream(id: "semqka", name: "Semqka DNS", protocolType: .doh, endpoint: "https://dns.semqka.xyz/dns-query", bootstrapIp: "2.27.106.187", port: 443, isCustom: false),
        DnsUpstream(id: "dagami", name: "Dagami DNS", protocolType: .doh, endpoint: "https://dns.dagami.ru/dns-query", bootstrapIp: "91.218.247.249", port: 443, isCustom: false),
        DnsUpstream(id: "lunemi", name: "Lunemi DNS", protocolType: .doh, endpoint: "https://lunemi.ru/dns-query", bootstrapIp: "2.26.229.27", port: 443, isCustom: false)
    ]

    private static let v2flyRawBase = "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"

    static let defaultAiCategories: [AiCategorySource] = [
        AiCategorySource(id: "openai", name: "OpenAI / ChatGPT", url: "\(v2flyRawBase)openai", enabled: true),
        AiCategorySource(id: "anthropic", name: "Anthropic / Claude", url: "\(v2flyRawBase)anthropic", enabled: true),
        AiCategorySource(id: "google-deepmind", name: "Google Gemini / DeepMind", url: "\(v2flyRawBase)google-deepmind", enabled: true),
        AiCategorySource(id: "perplexity", name: "Perplexity AI", url: "\(v2flyRawBase)perplexity", enabled: true),
        AiCategorySource(id: "xai", name: "xAI / Grok", url: "\(v2flyRawBase)xai", enabled: true),
        AiCategorySource(id: "cursor", name: "Cursor IDE", url: "\(v2flyRawBase)cursor", enabled: true),
        AiCategorySource(id: "github-copilot", name: "GitHub Copilot", url: "\(v2flyRawBase)github-copilot", enabled: true),
        AiCategorySource(id: "windsurf", name: "Windsurf / Codeium", url: "\(v2flyRawBase)windsurf", enabled: false),
        AiCategorySource(id: "huggingface", name: "Hugging Face", url: "\(v2flyRawBase)huggingface", enabled: false),
        AiCategorySource(id: "poe", name: "Poe", url: "\(v2flyRawBase)poe", enabled: false),
        AiCategorySource(id: "groq", name: "Groq", url: "\(v2flyRawBase)groq", enabled: false),
        AiCategorySource(id: "preset-dev", name: "Dev & GitHub / Maven", url: "builtin://dev", enabled: false),
        AiCategorySource(id: "preset-google", name: "Google & YouTube", url: "builtin://google", enabled: false),
        AiCategorySource(id: "preset-cdn", name: "Foreign CDN / Media", url: "builtin://cdn", enabled: false)
    ]

    static let warpMtu = 1280
    static let warpDefaultEndpoint = "engage.cloudflareclient.com"
    static let warpDefaultPort = 2408

    static let builtinCategoryDomains: [String: [String]] = [
        "preset-dev": [
            "github.com", "githubusercontent.com", "githubassets.com", "ghcr.io",
            "maven.org", "repo1.maven.org", "repo.maven.apache.org", "dl.google.com",
            "gradle.org", "npmjs.org", "registry.npmjs.org", "pypi.org",
            "files.pythonhosted.org", "docker.io", "docker.com", "crates.io",
            "gitlab.com", "huggingface.co"
        ],
        "preset-google": [
            "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
            "youtube.com", "youtu.be", "ytimg.com", "googlevideo.com",
            "ggpht.com", "gvt1.com", "gvt2.com"
        ],
        "preset-cdn": [
            "cloudflare.com", "cloudflare-dns.com", "cloudfront.net", "fastly.net",
            "akamaihd.net", "akamaized.net", "steampowered.com", "steamcommunity.com",
            "steamstatic.com", "steamcontent.com", "discord.com", "discordapp.com",
            "twitch.tv", "ttvnw.net", "spotify.com", "scdn.co"
        ]
    ]

    static let defaultUpstreams: [DnsUpstream] = [
        DnsUpstream(
            id: "cloudflare",
            name: "Cloudflare (1.1.1.1)",
            protocolType: .doh,
            endpoint: "https://cloudflare-dns.com/dns-query",
            bootstrapIp: "1.1.1.1",
            port: 443,
            isCustom: false
        ),
        DnsUpstream(
            id: "google",
            name: "Google (8.8.8.8)",
            protocolType: .doh,
            endpoint: "https://dns.google/dns-query",
            bootstrapIp: "8.8.8.8",
            port: 443,
            isCustom: false
        ),
        DnsUpstream(
            id: "quad9",
            name: "Quad9 (9.9.9.9)",
            protocolType: .doh,
            endpoint: "https://dns.quad9.net/dns-query",
            bootstrapIp: "9.9.9.9",
            port: 443,
            isCustom: false
        ),
        DnsUpstream(
            id: "system",
            name: "System DNS",
            protocolType: .system,
            endpoint: "system",
            bootstrapIp: "",
            port: 53,
            isCustom: false
        )
    ]

    static let defaultAdBlockLists: [AdBlockListSource] = [
        AdBlockListSource(
            id: "adguard",
            name: "AdGuard DNS Filter",
            url: "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            enabled: true
        ),
        AdBlockListSource(
            id: "oisd_small",
            name: "OISD Small",
            url: "https://small.oisd.nl/",
            enabled: false
        ),
        AdBlockListSource(
            id: "stevenblack",
            name: "StevenBlack Hosts",
            url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            enabled: false
        )
    ]

    static let baselineAdBlockRules: String = """
    ||doubleclick.net^
    ||googlesyndication.com^
    ||googleadservices.com^
    ||app-measurement.com^
    ||analytics.google.com^
    ||ads.facebook.com^
    ||mc.yandex.ru^
    ||an.yandex.ru^
    ||appmetrica.yandex.net^
    ||taboola.com^
    ||outbrain.com^
    """
}
