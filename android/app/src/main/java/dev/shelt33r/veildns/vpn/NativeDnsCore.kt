package dev.shelt33r.veildns.vpn

import dev.shelt33r.veildns.data.DnsLogAction
import dev.shelt33r.veildns.data.DnsLogEntry
import dev.shelt33r.veildns.data.DnsStats
import org.json.JSONArray
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

class NativeDnsCore(cacheCapacity: Int = 2048) {
    private val handleLock = ReentrantReadWriteLock()
    @Volatile
    private var handle: Long = 0L

    init {
        if (nativeLoaded) {
            handle = nativeCreate(cacheCapacity)
        }
    }

    val isAvailable: Boolean
        get() = handle != 0L

    fun setFlags(
        adBlockEnabled: Boolean,
        aiSplitEnabled: Boolean,
        antiLeakEnabled: Boolean,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int
    ) = handleLock.write {
        if (handle != 0L) {
            nativeSetFlags(handle, adBlockEnabled, aiSplitEnabled, antiLeakEnabled, tlsFragmentEnabled, tlsFragmentSize)
        }
    }

    fun setLoggingEnabled(enabled: Boolean) = handleLock.write {
        if (handle != 0L) nativeSetLoggingEnabled(handle, enabled)
    }

    fun setAiDomainsText(text: String) = handleLock.write {
        if (handle != 0L) nativeSetAiDomainsText(handle, text)
    }

    fun setWhitelistText(text: String) = handleLock.write {
        if (handle != 0L) nativeSetWhitelistText(handle, text)
    }

    fun clearAdBlock() = handleLock.write {
        if (handle != 0L) nativeClearAdBlock(handle)
    }

    fun addAdBlockRulesText(text: String): Int = handleLock.write {
        if (handle != 0L) nativeAddAdBlockRulesText(handle, text) else 0
    }

    fun finalizeAdBlock() = handleLock.write {
        if (handle != 0L) nativeFinalizeAdBlock(handle)
    }

    fun addQuickRule(listType: Int, domain: String) = handleLock.write {
        if (handle != 0L) nativeAddQuickRule(handle, listType, domain)
    }

    fun processIpPacket(
        inPacket: ByteArray,
        inLen: Int,
        nowSec: Long,
        outPacket: ByteArray,
        outMeta: IntArray
    ): Int = handleLock.read {
        val h = handle
        if (h == 0L || inLen <= 0 || inLen > inPacket.size) return@read ACTION_DROP
        nativeProcessIpPacket(h, inPacket, inLen, nowSec, outPacket, outMeta)
    }

    fun cachePut(
        domain: String,
        qtype: Int,
        qclass: Int,
        dnsResp: ByteArray,
        dnsRespLen: Int,
        ttlSec: Int,
        nowSec: Long
    ): Boolean = handleLock.read {
        val h = handle
        if (h == 0L || dnsRespLen <= 0 || dnsRespLen > dnsResp.size) return@read false
        nativeCachePut(h, domain, qtype, qclass, dnsResp, dnsRespLen, ttlSec, nowSec)
    }

    fun clearCache() = handleLock.write {
        handleLock.read {
            if (handle != 0L) nativeCacheClear(handle)
        }
    }

    fun getStats(): DnsStats = handleLock.read {
        val h = handle
        if (h == 0L) return@read DnsStats()
        val a = nativeGetStats(h) ?: return@read DnsStats()
        if (a.size < 11) return@read DnsStats()
        DnsStats(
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

    fun getRecentLogs(maxEntries: Int = 100): List<DnsLogEntry> = handleLock.read {
        val h = handle
        if (h == 0L) return@read emptyList()
        runCatching {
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
        handleLock.read {
            if (handle != 0L) nativeClearLogs(handle)
        }
    }

    fun recordResolvedIps(
        domain: String,
        dnsResp: ByteArray,
        dnsRespLen: Int,
        nowSec: Long
    ): Int = handleLock.read {
        val h = handle
        if (h == 0L || domain.isEmpty() || dnsRespLen <= 0 || dnsRespLen > dnsResp.size) return@read 0
        nativeRecordResolvedIps(h, domain, dnsResp, dnsRespLen, nowSec)
    }

    fun shouldRouteIpToWarp(ipv4HostOrder: Int, nowSec: Long, warpMode: Int): Boolean = handleLock.read {
        val h = handle
        if (h == 0L) return@read false
        nativeShouldRouteIpToWarp(h, ipv4HostOrder, nowSec, warpMode)
    }

    fun clearWarpRoutes() = handleLock.read {
        val h = handle
        if (h != 0L) nativeClearWarpRoutes(h)
    }

    fun searchRules(listType: Int, query: String, offset: Int, limit: Int): Pair<Int, List<String>> = handleLock.read {
        val h = handle
        if (h == 0L) return@read 0 to emptyList()
        val raw = nativeSearchRules(h, listType, query, offset, limit) ?: return@read 0 to emptyList()
        val sep = raw.indexOf('\t')
        if (sep < 0) return@read 0 to emptyList()
        val total = raw.substring(0, sep).toIntOrNull() ?: 0
        val body = raw.substring(sep + 1)
        val items = if (body.isEmpty()) emptyList() else body.split('\n').filter { it.isNotEmpty() }
        total to items
    }

    @Synchronized
    fun destroy() {
        val toDestroy = handleLock.write {
            val h = handle
            handle = 0L
            h
        }
        if (toDestroy != 0L) {
            nativeDestroy(toDestroy)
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
    private external fun nativeRecordResolvedIps(
        handle: Long,
        domain: String,
        dnsResp: ByteArray,
        dnsRespLen: Int,
        nowSec: Long
    ): Int
    private external fun nativeShouldRouteIpToWarp(
        handle: Long,
        ipv4HostOrder: Int,
        nowSec: Long,
        warpMode: Int
    ): Boolean
    private external fun nativeClearWarpRoutes(handle: Long)
    private external fun nativeIsExcludedLocalIpv4(ipv4HostOrder: Int): Boolean
    private external fun nativeSearchRules(
        handle: Long,
        listType: Int,
        query: String,
        offset: Int,
        limit: Int
    ): String?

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
