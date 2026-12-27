package dev.shelt33r.veildns.vpn

import dev.shelt33r.veildns.data.DnsLogAction
import dev.shelt33r.veildns.data.DnsLogEntry
import dev.shelt33r.veildns.data.DnsStats
import org.json.JSONArray

class NativeDnsCore(cacheCapacity: Int = 2048) {
    private var handle: Long = 0L

    init {
        if (nativeLoaded) {
            handle = nativeCreate(cacheCapacity)
        }
    }

    val isAvailable: Boolean
        get() = handle != 0L

    @Synchronized
    fun setFlags(
        adBlockEnabled: Boolean,
        aiSplitEnabled: Boolean,
        antiLeakEnabled: Boolean,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int
    ) {
        if (handle != 0L) {
            nativeSetFlags(handle, adBlockEnabled, aiSplitEnabled, antiLeakEnabled, tlsFragmentEnabled, tlsFragmentSize)
        }
    }

    @Synchronized
    fun setLoggingEnabled(enabled: Boolean) {
        if (handle != 0L) nativeSetLoggingEnabled(handle, enabled)
    }

    @Synchronized
    fun setAiDomainsText(text: String) {
        if (handle != 0L) nativeSetAiDomainsText(handle, text)
    }

    @Synchronized
    fun setWhitelistText(text: String) {
        if (handle != 0L) nativeSetWhitelistText(handle, text)
    }

    @Synchronized
    fun clearAdBlock() {
        if (handle != 0L) nativeClearAdBlock(handle)
    }

    @Synchronized
    fun addAdBlockRulesText(text: String): Int {
        return if (handle != 0L) nativeAddAdBlockRulesText(handle, text) else 0
    }

    @Synchronized
    fun finalizeAdBlock() {
        if (handle != 0L) nativeFinalizeAdBlock(handle)
    }

    @Synchronized
    fun addQuickRule(listType: Int, domain: String) {
        if (handle != 0L) nativeAddQuickRule(handle, listType, domain)
    }

    fun processIpPacket(
        inPacket: ByteArray,
        inLen: Int,
        nowSec: Long,
        outPacket: ByteArray,
        outMeta: IntArray
    ): Int {
        val h = handle
        if (h == 0L) return ACTION_DROP
        return nativeProcessIpPacket(h, inPacket, inLen, nowSec, outPacket, outMeta)
    }

    fun cachePut(
        domain: String,
        qtype: Int,
        qclass: Int,
        dnsResp: ByteArray,
        dnsRespLen: Int,
        ttlSec: Int,
        nowSec: Long
    ): Boolean {
        val h = handle
        if (h == 0L) return false
        return nativeCachePut(h, domain, qtype, qclass, dnsResp, dnsRespLen, ttlSec, nowSec)
    }

    @Synchronized
    fun clearCache() {
        if (handle != 0L) nativeCacheClear(handle)
    }

    fun getStats(): DnsStats {
        val h = handle
        if (h == 0L) return DnsStats()
        val a = nativeGetStats(h) ?: return DnsStats()
        if (a.size < 11) return DnsStats()
        return DnsStats(
            totalQueries = a[0],
            adsBlocked = a[1],
            aiRouted = a[2],
            antiLeakBlocked = a[3],
            cacheHits = a[4],
            whitelistHits = a[5],
            domainCount = a[6],
            aiDomainCount = a[7],
            whitelistCount = a[8],
            memoryBytes = a[9],
            cacheEntries = a[10]
        )
    }

    fun getRecentLogs(maxEntries: Int = 100): List<DnsLogEntry> {
        val h = handle
        if (h == 0L) return emptyList()
        return runCatching {
            val raw = nativeGetRecentLogsJson(h, maxEntries) ?: "[]"
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val obj = arr.optJSONObject(i) ?: continue
                    add(
                        DnsLogEntry(
                            timestampSec = obj.optLong("t"),
                            qtype = obj.optInt("q"),
                            action = DnsLogAction.fromCode(obj.optInt("a")),
                            domain = obj.optString("d")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun clearLogs() {
        if (handle != 0L) nativeClearLogs(handle)
    }

    @Synchronized
    fun destroy() {
        if (handle != 0L) {
            nativeDestroy(handle)
            handle = 0L
        }
    }

    private external fun nativeCreate(cacheCapacity: Int): Long
    private external fun nativeDestroy(handle: Long)
    private external fun nativeSetFlags(
        handle: Long,
        adBlockEnabled: Boolean,
        aiSplitEnabled: Boolean,
        antiLeakEnabled: Boolean,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int
    )
    private external fun nativeSetLoggingEnabled(handle: Long, enabled: Boolean)
    private external fun nativeSetAiDomainsText(handle: Long, text: String)
    private external fun nativeSetWhitelistText(handle: Long, text: String)
    private external fun nativeClearAdBlock(handle: Long)
    private external fun nativeAddAdBlockRulesText(handle: Long, text: String): Int
    private external fun nativeFinalizeAdBlock(handle: Long)
    private external fun nativeAddQuickRule(handle: Long, listType: Int, domain: String)
    private external fun nativeProcessIpPacket(
        handle: Long,
        inPacket: ByteArray,
        inLen: Int,
        nowSec: Long,
        outPacket: ByteArray,
        outMeta: IntArray
    ): Int
    private external fun nativeCachePut(
        handle: Long,
        domain: String,
        qtype: Int,
        qclass: Int,
        dnsResp: ByteArray,
        dnsRespLen: Int,
        ttlSec: Int,
        nowSec: Long
    ): Boolean
    private external fun nativeCacheClear(handle: Long)
    private external fun nativeGetStats(handle: Long): LongArray?
    private external fun nativeGetRecentLogsJson(handle: Long, maxEntries: Int): String?
    private external fun nativeClearLogs(handle: Long)

    companion object {
        const val ACTION_DROP = 0
        const val ACTION_FORWARD_DEFAULT = 1
        const val ACTION_FORWARD_AI = 2
        const val ACTION_BLOCK_AD = 3
        const val ACTION_BLOCK_ANTILEAK = 4
        const val ACTION_CACHE_HIT = 5

        const val LIST_WHITELIST = 0
        const val LIST_AI = 1
        const val LIST_ADBLOCK = 2

        private val nativeLoaded: Boolean = try {
            System.loadLibrary("veildns_native")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        }
    }
}
