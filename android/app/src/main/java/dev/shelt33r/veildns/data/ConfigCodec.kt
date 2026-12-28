package dev.shelt33r.veildns.data

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

object ConfigCodec {
    fun toJsonString(config: VeilConfig): String {
        val root = JSONObject()
        root.put("version", config.version)
        root.put("language", config.language)
        root.put("oledMode", config.oledMode)
        root.put("adBlockEnabled", config.adBlockEnabled)
        root.put("aiSplitEnabled", config.aiSplitEnabled)
        root.put("antiLeakEnabled", config.antiLeakEnabled)
        root.put("tlsFragmentEnabled", config.tlsFragmentEnabled)
        root.put("tlsFragmentSize", config.tlsFragmentSize)
        root.put("loggingEnabled", config.loggingEnabled)
        root.put("warpEnabled", config.warpEnabled)
        root.put("warpRoutingMode", config.warpRoutingMode.id)
        root.put("aiUpstreamId", config.aiUpstreamId)
        root.put("customAiUpstream", upstreamToJson(config.customAiUpstream))
        root.put("defaultUpstreamId", config.defaultUpstreamId)
        root.put("customDefaultUpstream", upstreamToJson(config.customDefaultUpstream))
        root.put("aiDomains", JSONArray(config.aiDomains))
        root.put("aiCategories", JSONArray().apply {
            config.aiCategories.forEach { cat ->
                put(JSONObject().apply {
                    put("id", cat.id)
                    put("name", cat.name)
                    put("url", cat.url)
                    put("enabled", cat.enabled)
                })
            }
        })
        root.put("whitelistDomains", JSONArray(config.whitelistDomains))
        root.put("customAdBlockRules", JSONArray(config.customAdBlockRules))
        root.put("adBlockLists", JSONArray().apply {
            config.adBlockLists.forEach { src ->
                put(JSONObject().apply {
                    put("id", src.id)
                    put("name", src.name)
                    put("url", src.url)
                    put("enabled", src.enabled)
                })
            }
        })
        root.put("excludedPackages", JSONArray(config.excludedPackages.toList().sorted()))
        return root.toString(2)
    }

    fun encodeBase64(config: VeilConfig): String {
        val bytes = toJsonString(config).toByteArray(Charsets.UTF_8)
        return "veildns://" + Base64.getEncoder().encodeToString(bytes)
    }

    fun decode(rawInput: String): Result<VeilConfig> = runCatching {
        val trimmed = rawInput.trim()
        require(trimmed.isNotEmpty()) { "Empty config" }
        val jsonText = when {
            trimmed.startsWith("veildns://", ignoreCase = true) -> {
                val b64 = trimmed.substringAfter("://").replace("\\s+".toRegex(), "")
                String(Base64.getDecoder().decode(b64), Charsets.UTF_8)
            }
            trimmed.startsWith("{") -> trimmed
            else -> {
                String(Base64.getDecoder().decode(trimmed.replace("\\s+".toRegex(), "")), Charsets.UTF_8)
            }
        }
        fromJsonString(jsonText)
    }

    fun fromJsonString(jsonText: String): VeilConfig {
        val root = JSONObject(jsonText)
        val defaults = VeilConfig()
        val aiDomains = readStringList(root.optJSONArray("aiDomains"))
            .ifEmpty { VeilDefaults.DEFAULT_AI_DOMAINS }
        val whitelist = readStringList(root.optJSONArray("whitelistDomains"))
        val customAds = readStringList(root.optJSONArray("customAdBlockRules"))
        val excluded = readStringList(root.optJSONArray("excludedPackages")).toSet()

        val aiCatsArr = root.optJSONArray("aiCategories")
        val aiCategories = if (aiCatsArr != null && aiCatsArr.length() > 0) {
            buildList {
                for (i in 0 until aiCatsArr.length()) {
                    val obj = aiCatsArr.optJSONObject(i) ?: continue
                    add(
                        AiCategorySource(
                            id = obj.optString("id"),
                            name = obj.optString("name"),
                            url = obj.optString("url"),
                            enabled = obj.optBoolean("enabled", false)
                        )
                    )
                }
            }
        } else {
            VeilDefaults.DEFAULT_AI_CATEGORIES
        }

        val listsArr = root.optJSONArray("adBlockLists")
        val adBlockLists = if (listsArr != null && listsArr.length() > 0) {
            buildList {
                for (i in 0 until listsArr.length()) {
                    val obj = listsArr.optJSONObject(i) ?: continue
                    add(
                        AdBlockListSource(
                            id = obj.optString("id"),
                            name = obj.optString("name"),
                            url = obj.optString("url"),
                            enabled = obj.optBoolean("enabled", false)
                        )
                    )
                }
            }
        } else {
            VeilDefaults.DEFAULT_ADBLOCK_LISTS
        }

        return VeilConfig(
            version = root.optInt("version", 1),
            language = root.optString("language", defaults.language),
            oledMode = root.optBoolean("oledMode", defaults.oledMode),
            adBlockEnabled = root.optBoolean("adBlockEnabled", defaults.adBlockEnabled),
            aiSplitEnabled = root.optBoolean("aiSplitEnabled", defaults.aiSplitEnabled),
            antiLeakEnabled = root.optBoolean("antiLeakEnabled", defaults.antiLeakEnabled),
            tlsFragmentEnabled = root.optBoolean("tlsFragmentEnabled", defaults.tlsFragmentEnabled),
            tlsFragmentSize = root.optInt("tlsFragmentSize", defaults.tlsFragmentSize).coerceIn(1, 32),
            loggingEnabled = root.optBoolean("loggingEnabled", defaults.loggingEnabled),
            warpEnabled = root.optBoolean("warpEnabled", defaults.warpEnabled),
            warpRoutingMode = WarpRoutingMode.fromId(root.optString("warpRoutingMode", defaults.warpRoutingMode.id)),
            aiUpstreamId = root.optString("aiUpstreamId", defaults.aiUpstreamId).let {
                if (it == "comss" || it.isBlank()) "magicdns" else it
            },
            customAiUpstream = (root.optJSONObject("customAiUpstream")?.let(::jsonToUpstream)
                ?: defaults.customAiUpstream).let { u ->
                if (u.endpoint == "udp://100.100.100.100:53" || u.bootstrapIp == "100.100.100.100" || u.endpoint == "https://dns.comss.one/dns-query") {
                    defaults.customAiUpstream
                } else u
            },
            defaultUpstreamId = root.optString("defaultUpstreamId", defaults.defaultUpstreamId),
            customDefaultUpstream = root.optJSONObject("customDefaultUpstream")?.let(::jsonToUpstream)
                ?: defaults.customDefaultUpstream,
            aiDomains = aiDomains,
            aiCategories = aiCategories,
            whitelistDomains = whitelist,
            customAdBlockRules = customAds,
            adBlockLists = adBlockLists,
            excludedPackages = excluded
        )
    }

    private fun upstreamToJson(u: DnsUpstream): JSONObject = JSONObject().apply {
        put("id", u.id)
        put("name", u.name)
        put("protocol", u.protocol.id)
        put("endpoint", u.endpoint)
        put("bootstrapIp", u.bootstrapIp)
        put("port", u.port)
        put("isCustom", u.isCustom)
    }

    private fun jsonToUpstream(obj: JSONObject): DnsUpstream = DnsUpstream(
        id = obj.optString("id", "custom"),
        name = obj.optString("name", "Custom DNS"),
        protocol = UpstreamProtocol.fromId(obj.optString("protocol", "doh")),
        endpoint = obj.optString("endpoint", ""),
        bootstrapIp = obj.optString("bootstrapIp", ""),
        port = obj.optInt("port", 443).coerceIn(1, 65535),
        isCustom = obj.optBoolean("isCustom", true)
    )

    private fun readStringList(arr: JSONArray?): List<String> {
        if (arr == null) return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val value = arr.optString(i).trim()
                if (value.isNotEmpty()) add(value)
            }
        }
    }
}
