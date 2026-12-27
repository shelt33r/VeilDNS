package dev.shelt33r.veildns

import dev.shelt33r.veildns.data.ConfigCodec
import dev.shelt33r.veildns.data.UpstreamProtocol
import dev.shelt33r.veildns.data.VeilConfig
import dev.shelt33r.veildns.data.VeilDefaults
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ConfigCodecTest {
    @Test
    fun defaultAiDomainsContainRequiredServices() {
        val list = VeilDefaults.DEFAULT_AI_DOMAINS
        assertTrue(list.size >= 37)
        assertTrue(list.contains("gemini.google.com"))
        assertTrue(list.contains("chatgpt.com"))
        assertTrue(list.contains("openai.com"))
        assertTrue(list.contains("claude.ai"))
        assertTrue(list.contains("grok.com"))
        assertTrue(list.contains("perplexity.ai"))
        assertTrue(list.contains("midjourney.com"))
        assertTrue(list.contains("udio.com"))
        assertTrue(VeilDefaults.AI_UPSTREAMS.size >= 13)
        assertTrue(VeilDefaults.DEFAULT_AI_CATEGORIES.size >= 10)
    }

    @Test
    fun roundTripBase64Config() {
        val original = VeilConfig(
            language = "en",
            oledMode = true,
            adBlockEnabled = false,
            aiSplitEnabled = true,
            antiLeakEnabled = true,
            tlsFragmentEnabled = true,
            tlsFragmentSize = 3,
            aiUpstreamId = "controld",
            defaultUpstreamId = "quad9",
            whitelistDomains = listOf("bank.example.com"),
            customAdBlockRules = listOf("||ads.example.net^"),
            excludedPackages = setOf("com.example.bank")
        )

        val encoded = ConfigCodec.encodeBase64(original)
        assertTrue(encoded.startsWith("veildns://"))
        val decoded = ConfigCodec.decode(encoded).getOrThrow()

        assertEquals(original.language, decoded.language)
        assertEquals(original.oledMode, decoded.oledMode)
        assertEquals(original.adBlockEnabled, decoded.adBlockEnabled)
        assertEquals(original.aiUpstreamId, decoded.aiUpstreamId)
        assertEquals(original.defaultUpstreamId, decoded.defaultUpstreamId)
        assertEquals(original.whitelistDomains, decoded.whitelistDomains)
        assertEquals(original.customAdBlockRules, decoded.customAdBlockRules)
        assertEquals(original.excludedPackages, decoded.excludedPackages)
        assertEquals(UpstreamProtocol.DOH, decoded.activeAiUpstream().protocol)
    }

    @Test
    fun roundTripRawJsonConfig() {
        val original = VeilConfig(tlsFragmentSize = 5)
        val json = ConfigCodec.toJsonString(original)
        val decoded = ConfigCodec.decode(json).getOrThrow()
        assertEquals(5, decoded.tlsFragmentSize)
    }
}
