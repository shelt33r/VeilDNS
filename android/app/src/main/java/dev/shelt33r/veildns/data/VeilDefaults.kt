package dev.shelt33r.veildns.data

object VeilDefaults {
    const val TUNNEL_LOCAL_IP = "10.111.111.2"
    const val TUNNEL_DNS_IP = "10.111.111.1"
    const val WARP_MTU = 1280
    const val WARP_DEFAULT_ENDPOINT = "engage.cloudflareclient.com"
    const val WARP_DEFAULT_PORT = 2408

    val DEFAULT_AI_DOMAINS: List<String> = listOf(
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
    )

    val AI_UPSTREAMS: List<DnsUpstream> = listOf(
        DnsUpstream(
            id = "magicdns",
            name = "MagicDNS (DoH)",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.magicdns.ru/dns-query",
            bootstrapIp = "217.144.190.216",
            port = 443
        ),
        DnsUpstream(
            id = "adguard_unfiltered",
            name = "AdGuard Unfiltered",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://unfiltered.adguard-dns.com/dns-query",
            bootstrapIp = "94.140.14.140",
            port = 443
        ),
        DnsUpstream(
            id = "controld",
            name = "ControlD Uncensored",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://freedns.controld.com/p0",
            bootstrapIp = "76.76.2.0",
            port = 443
        ),
        DnsUpstream(
            id = "magicinfo",
            name = "MagicInfo DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://api.magicinfo.art/dns-query",
            bootstrapIp = "217.144.190.216",
            port = 443
        ),
        DnsUpstream(
            id = "zombiez",
            name = "Zombiez DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.zombiez.ru/dns-query",
            bootstrapIp = "186.243.168.31",
            port = 443
        ),
        DnsUpstream(
            id = "geohide",
            name = "GeoHide EU",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://eu.geohide.ru/dns-query",
            bootstrapIp = "143.20.64.192",
            port = 443
        ),
        DnsUpstream(
            id = "geodema",
            name = "GeoDema DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.geodema.love/dns-query",
            bootstrapIp = "2.27.169.10",
            port = 443
        ),
        DnsUpstream(
            id = "wlrus",
            name = "WLRus DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.wlrus.cfd/dns-query",
            bootstrapIp = "95.85.240.254",
            port = 443
        ),
        DnsUpstream(
            id = "zapret",
            name = "Zapret.moe DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.zapret.moe/dns-query",
            bootstrapIp = "172.67.164.60",
            port = 443
        ),
        DnsUpstream(
            id = "shecan",
            name = "Shecan Free DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://free.shecan.ir/dns-query",
            bootstrapIp = "185.51.200.2",
            port = 443
        ),
        DnsUpstream(
            id = "bezmezhau",
            name = "Bezmezhau DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.bezmezhau.com/dns-query",
            bootstrapIp = "143.20.64.55",
            port = 443
        ),
        DnsUpstream(
            id = "semqka",
            name = "Semqka DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.semqka.xyz/dns-query",
            bootstrapIp = "2.27.106.187",
            port = 443
        ),
        DnsUpstream(
            id = "dagami",
            name = "Dagami DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.dagami.ru/dns-query",
            bootstrapIp = "91.218.247.249",
            port = 443
        ),
        DnsUpstream(
            id = "lunemi",
            name = "Lunemi DNS",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://lunemi.ru/dns-query",
            bootstrapIp = "2.26.229.27",
            port = 443
        )
    )

    private const val V2FLY_RAW_BASE =
        "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/"

    val DEFAULT_AI_CATEGORIES: List<AiCategorySource> = listOf(
        AiCategorySource("openai", "OpenAI / ChatGPT", "${V2FLY_RAW_BASE}openai", enabled = true),
        AiCategorySource("anthropic", "Anthropic / Claude", "${V2FLY_RAW_BASE}anthropic", enabled = true),
        AiCategorySource("google-deepmind", "Google Gemini / DeepMind", "${V2FLY_RAW_BASE}google-deepmind", enabled = true),
        AiCategorySource("perplexity", "Perplexity AI", "${V2FLY_RAW_BASE}perplexity", enabled = true),
        AiCategorySource("xai", "xAI / Grok", "${V2FLY_RAW_BASE}xai", enabled = true),
        AiCategorySource("cursor", "Cursor IDE", "${V2FLY_RAW_BASE}cursor", enabled = true),
        AiCategorySource("github-copilot", "GitHub Copilot", "${V2FLY_RAW_BASE}github-copilot", enabled = true),
        AiCategorySource("windsurf", "Windsurf / Codeium", "${V2FLY_RAW_BASE}windsurf", enabled = false),
        AiCategorySource("huggingface", "Hugging Face", "${V2FLY_RAW_BASE}huggingface", enabled = false),
        AiCategorySource("poe", "Poe", "${V2FLY_RAW_BASE}poe", enabled = false),
        AiCategorySource("groq", "Groq", "${V2FLY_RAW_BASE}groq", enabled = false),
        AiCategorySource("preset-dev", "Dev & GitHub / Maven", "builtin://dev", enabled = false),
        AiCategorySource("preset-google", "Google & YouTube", "builtin://google", enabled = false),
        AiCategorySource("preset-cdn", "Foreign CDN / Media", "builtin://cdn", enabled = false)
    )

    val BUILTIN_CATEGORY_DOMAINS: Map<String, List<String>> = mapOf(
        "preset-dev" to listOf(
            "github.com",
            "githubusercontent.com",
            "githubassets.com",
            "ghcr.io",
            "maven.org",
            "repo1.maven.org",
            "repo.maven.apache.org",
            "dl.google.com",
            "gradle.org",
            "npmjs.org",
            "registry.npmjs.org",
            "pypi.org",
            "files.pythonhosted.org",
            "docker.io",
            "docker.com",
            "crates.io",
            "static.crates.io",
            "gitlab.com",
            "huggingface.co"
        ),
        "preset-google" to listOf(
            "google.com",
            "googleapis.com",
            "gstatic.com",
            "googleusercontent.com",
            "youtube.com",
            "youtu.be",
            "ytimg.com",
            "googlevideo.com",
            "ggpht.com",
            "gvt1.com",
            "gvt2.com"
        ),
        "preset-cdn" to listOf(
            "cloudflare.com",
            "cloudflare-dns.com",
            "cloudfront.net",
            "fastly.net",
            "akamaihd.net",
            "akamaized.net",
            "steampowered.com",
            "steamcommunity.com",
            "steamstatic.com",
            "steamcontent.com",
            "discord.com",
            "discordapp.com",
            "discordapp.net",
            "twitch.tv",
            "ttvnw.net",
            "spotify.com",
            "scdn.co"
        )
    )

    val DEFAULT_UPSTREAMS: List<DnsUpstream> = listOf(
        DnsUpstream(
            id = "cloudflare",
            name = "Cloudflare (1.1.1.1)",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://cloudflare-dns.com/dns-query",
            bootstrapIp = "1.1.1.1",
            port = 443
        ),
        DnsUpstream(
            id = "google",
            name = "Google (8.8.8.8)",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.google/dns-query",
            bootstrapIp = "8.8.8.8",
            port = 443
        ),
        DnsUpstream(
            id = "quad9",
            name = "Quad9 (9.9.9.9)",
            protocol = UpstreamProtocol.DOH,
            endpoint = "https://dns.quad9.net/dns-query",
            bootstrapIp = "9.9.9.9",
            port = 443
        ),
        DnsUpstream(
            id = "system",
            name = "System DNS",
            protocol = UpstreamProtocol.SYSTEM,
            endpoint = "system",
            bootstrapIp = "",
            port = 53
        )
    )

    val DEFAULT_ADBLOCK_LISTS: List<AdBlockListSource> = listOf(
        AdBlockListSource(
            id = "adguard",
            name = "AdGuard DNS Filter",
            url = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
            enabled = true
        ),
        AdBlockListSource(
            id = "oisd_small",
            name = "OISD Small",
            url = "https://small.oisd.nl/",
            enabled = false
        ),
        AdBlockListSource(
            id = "stevenblack",
            name = "StevenBlack Hosts",
            url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            enabled = false
        )
    )

    val BASELINE_ADBLOCK_RULES: String = """
        ||doubleclick.net^
        ||googlesyndication.com^
        ||googleadservices.com^
        ||adservice.google.com^
        ||app-measurement.com^
        ||analytics.google.com^
        ||ads.facebook.com^
        ||an.facebook.com^
        ||ads.twitter.com^
        ||ads.tiktok.com^
        ||mc.yandex.ru^
        ||an.yandex.ru^
        ||appmetrica.yandex.net^
        ||taboola.com^
        ||outbrain.com^
    """.trimIndent()
}
