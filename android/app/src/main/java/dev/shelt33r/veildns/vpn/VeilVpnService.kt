package dev.shelt33r.veildns.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.ServiceCompat
import dev.shelt33r.veildns.MainActivity
import dev.shelt33r.veildns.R
import dev.shelt33r.veildns.data.VeilDefaults
import dev.shelt33r.veildns.data.VeilRepository
import dev.shelt33r.veildns.data.WarpConnectionState
import dev.shelt33r.veildns.data.WarpRoutingMode
import dev.shelt33r.veildns.data.WarpStatus
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket

class VeilVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val tunWriteLock = Any()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile
    private var lastNetworkHandle: Long = 0L
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetJob: Job? = null
    private var warpRecvJob: Job? = null
    private var warpKeepaliveJob: Job? = null
    private var routeRefreshJob: Job? = null
    @Volatile
    private var warpSessionHandle: Long = 0L
    @Volatile
    private var warpSocket: DatagramSocket? = null
    @Volatile
    private var warpAssignedIpv4: String? = null
    @Volatile
    private var warpAssignedIpv6: String? = null
    private val dynamicWarpIps = linkedSetOf<String>()
    private lateinit var repository: VeilRepository

    override fun onCreate() {
        super.onCreate()
        repository = VeilRepository.get(this)
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
        super.onRevoke()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (intent?.action == ACTION_RECONFIGURE) {
            if (tunInterface != null) {
                stopTunnel()
                startTunnel()
            }
            return START_STICKY
        }
        val fgStarted = try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                buildNotification(),
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                } else {
                    0
                }
            )
            true
        } catch (_: Exception) {
            false
        }
        if (!fgStarted) {
            repository.setVpnActive(false)
            stopSelf()
            return START_NOT_STICKY
        }
        startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        if (tunInterface != null) return
        val cfg = repository.config.value

        val builder = Builder()
            .setSession("VeilDNS")
            .setMtu(if (cfg.warpEnabled) VeilDefaults.WARP_MTU else 1500)
            .addAddress(VeilDefaults.TUNNEL_LOCAL_IP, 32)
            .addDnsServer(VeilDefaults.TUNNEL_DNS_IP)
            // Intercept virtual DNS IP to keep battery usage minimal when WARP is off.
            .addRoute(VeilDefaults.TUNNEL_DNS_IP, 32)

        runCatching { builder.addDisallowedApplication(packageName) }
        cfg.excludedPackages.forEach { pkg ->
            runCatching { builder.addDisallowedApplication(pkg) }
        }

        val pfd = runCatching { builder.establish() }.getOrNull() ?: run {
            repository.setVpnActive(false)
            stopSelf()
            return
        }
        tunInterface = pfd
        repository.setVpnActive(true)
        registerNetworkCallback()

        packetJob = serviceScope.launch {
            runPacketLoop(pfd)
        }

        // Zero-Overhead: do NOT create WireGuard session or send keepalives when WARP is disabled.
        if (cfg.warpEnabled) {
            serviceScope.launch {
                startWarpSession(pfd)
            }
        } else {
            repository.setWarpStatus(WarpStatus(state = WarpConnectionState.OFF))
        }
    }

    private suspend fun startWarpSession(pfd: ParcelFileDescriptor) {
        repository.setWarpStatus(WarpStatus(state = WarpConnectionState.CONNECTING))
        val creds = repository.ensureWarpCredentials().getOrElse { err ->
            repository.setWarpStatus(
                WarpStatus(
                    state = WarpConnectionState.ERROR,
                    error = err.message ?: "WARP registration failed"
                )
            )
            return
        }
        val handshake = WarpClient.performHandshake(creds) { sock -> protect(sock) }
            .getOrElse { err ->
                repository.setWarpStatus(
                    WarpStatus(
                        state = WarpConnectionState.ERROR,
                        endpoint = "${creds.endpointHost}:${creds.endpointPort}",
                        error = err.message ?: "WireGuard handshake failed"
                    )
                )
                return
            }

        val (handle, socket) = handshake
        warpSessionHandle = handle
        warpSocket = socket
        warpAssignedIpv4 = creds.assignedIpv4
        warpAssignedIpv6 = creds.assignedIpv6.takeIf { it.isNotBlank() }
        socket.soTimeout = 0

        val colo = WarpClient.fetchNearestColo()
        repository.setWarpStatus(
            WarpStatus(
                state = WarpConnectionState.CONNECTED,
                colo = colo,
                endpoint = "${creds.endpointHost}:${creds.endpointPort}",
                assignedIpv4 = creds.assignedIpv4
            )
        )

        // Rebuild TUN with WARP assigned IPv4 (required as source IP by Cloudflare) and active routes.
        val activePfd = reestablishTunKeepingWarp(creds.assignedIpv4) ?: pfd

        restartWarpRecvLoop(handle, socket, activePfd)

        warpKeepaliveJob = serviceScope.launch {
            val kaBuf = ByteArray(64)
            while (isActive && warpSessionHandle == handle) {
                delay(25_000L)
                val n = WarpNative.buildKeepalive(handle, kaBuf)
                if (n > 0) {
                    runCatching { socket.send(DatagramPacket(kaBuf, n)) }
                }
            }
        }
    }

    private fun restartWarpRecvLoop(handle: Long, socket: DatagramSocket, pfd: ParcelFileDescriptor) {
        warpRecvJob?.cancel()
        val tunOut = FileOutputStream(pfd.fileDescriptor)
        warpRecvJob = serviceScope.launch {
            val rxBuf = ByteArray(2048)
            val ipOut = ByteArray(2048)
            val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
            while (isActive && warpSessionHandle == handle) {
                try {
                    socket.receive(rxPkt)
                    val decoded = WarpNative.decryptTransport(handle, rxBuf, rxPkt.length, ipOut)
                    if (decoded > 0) {
                        synchronized(tunWriteLock) {
                            runCatching { tunOut.write(ipOut, 0, decoded) }
                        }
                    }
                } catch (_: Exception) {
                    break
                }
            }
        }
    }

    @Synchronized
    private fun reestablishTunKeepingWarp(assignedIpv4: String?): ParcelFileDescriptor? {
        val cfg = repository.config.value
        val builder = Builder()
            .setSession("VeilDNS")
            .setMtu(if (cfg.warpEnabled) VeilDefaults.WARP_MTU else 1500)
            .addAddress(
                if (cfg.warpEnabled && !assignedIpv4.isNullOrBlank()) assignedIpv4 else VeilDefaults.TUNNEL_LOCAL_IP,
                32
            )
            .addDnsServer(VeilDefaults.TUNNEL_DNS_IP)
            .addRoute(VeilDefaults.TUNNEL_DNS_IP, 32)

        if (cfg.warpEnabled && warpSessionHandle != 0L) {
            if (cfg.warpRoutingMode == WarpRoutingMode.GLOBAL || cfg.warpRoutingMode == WarpRoutingMode.WARP_ONLY) {
                for ((prefix, len) in GLOBAL_PUBLIC_IPV4_CIDRS) {
                    runCatching { builder.addRoute(prefix, len) }
                }
                val v6 = warpAssignedIpv6
                if (!v6.isNullOrBlank()) {
                    runCatching {
                        builder.addAddress(v6, 128)
                        builder.addRoute("2000::", 3)
                    }
                }
            } else {
                val snapshot = synchronized(dynamicWarpIps) { dynamicWarpIps.toList() }
                for (ip in snapshot) {
                    runCatching { builder.addRoute(ip, 32) }
                }
            }
        }

        runCatching { builder.addDisallowedApplication(packageName) }
        cfg.excludedPackages.forEach { pkg ->
            runCatching { builder.addDisallowedApplication(pkg) }
        }

        val newPfd = runCatching { builder.establish() }.getOrNull() ?: return null
        val oldPfd = tunInterface
        tunInterface = newPfd

        packetJob?.cancel()
        packetJob = serviceScope.launch { runPacketLoop(newPfd) }

        val h = warpSessionHandle
        val sock = warpSocket
        if (h != 0L && sock != null) {
            restartWarpRecvLoop(h, sock, newPfd)
        }
        runCatching { oldPfd?.close() }
        return newPfd
    }

    private fun scheduleSplitRouteRefresh() {
        if (routeRefreshJob?.isActive == true) return
        routeRefreshJob = serviceScope.launch {
            delay(1500L)
            if (warpSessionHandle != 0L &&
                repository.config.value.warpEnabled &&
                repository.config.value.warpRoutingMode == WarpRoutingMode.SPLIT
            ) {
                reestablishTunKeepingWarp(warpAssignedIpv4)
            }
        }
    }

    private fun extractIpv4StringsFromAnswer(dns: ByteArray): List<String> {
        if (dns.size < 12) return emptyList()
        val qdCount = ((dns[4].toInt() and 0xFF) shl 8) or (dns[5].toInt() and 0xFF)
        val anCount = ((dns[6].toInt() and 0xFF) shl 8) or (dns[7].toInt() and 0xFF)
        if (anCount == 0) return emptyList()
        var pos = 12
        repeat(qdCount) {
            pos = skipDnsNameBytes(dns, pos) ?: return emptyList()
            pos += 4
            if (pos > dns.size) return emptyList()
        }
        val out = mutableListOf<String>()
        repeat(anCount) {
            pos = skipDnsNameBytes(dns, pos) ?: return out
            if (pos + 10 > dns.size) return out
            val rtype = ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
            val rclass = ((dns[pos + 2].toInt() and 0xFF) shl 8) or (dns[pos + 3].toInt() and 0xFF)
            val rdLen = ((dns[pos + 8].toInt() and 0xFF) shl 8) or (dns[pos + 9].toInt() and 0xFF)
            pos += 10
            if (pos + rdLen > dns.size) return out
            if (rtype == 1 && rclass == 1 && rdLen == 4) {
                val a = dns[pos].toInt() and 0xFF
                val b = dns[pos + 1].toInt() and 0xFF
                val c = dns[pos + 2].toInt() and 0xFF
                val d = dns[pos + 3].toInt() and 0xFF
                out.add("$a.$b.$c.$d")
            }
            pos += rdLen
        }
        return out
    }

    private fun skipDnsNameBytes(dns: ByteArray, start: Int): Int? {
        var pos = start
        var jumped = 0
        while (pos < dns.size && jumped++ < 64) {
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) return if (pos + 2 <= dns.size) pos + 2 else null
            pos += 1 + len
        }
        return null
    }

    private fun stopWarpSession() {
        routeRefreshJob?.cancel()
        routeRefreshJob = null
        warpRecvJob?.cancel()
        warpRecvJob = null
        warpKeepaliveJob?.cancel()
        warpKeepaliveJob = null
        val sock = warpSocket
        warpSocket = null
        warpAssignedIpv4 = null
        warpAssignedIpv6 = null
        runCatching { sock?.close() }
        val h = warpSessionHandle
        warpSessionHandle = 0L
        if (h != 0L) {
            WarpNative.destroySession(h)
        }
        synchronized(dynamicWarpIps) { dynamicWarpIps.clear() }
        repository.core.clearWarpRoutes()
        repository.setWarpStatus(WarpStatus(state = WarpConnectionState.OFF))
    }

    private fun runPacketLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val inBuf = ByteArray(2048)
        val outBuf = ByteArray(2048)
        val outMeta = IntArray(2)
        val core = repository.core

        try {
            while (serviceScope.isActive && tunInterface != null) {
                val readLen = try {
                    input.read(inBuf)
                } catch (_: Exception) {
                    break
                }
                if (readLen <= 0) continue

                val nowSec = System.currentTimeMillis() / 1000L
                val action = core.processIpPacket(inBuf, readLen, nowSec, outBuf, outMeta)

                when (action) {
                    NativeDnsCore.ACTION_BLOCK_AD,
                    NativeDnsCore.ACTION_BLOCK_ANTILEAK,
                    NativeDnsCore.ACTION_CACHE_HIT -> {
                        val outLen = outMeta[0]
                        if (outLen > 0) {
                            synchronized(tunWriteLock) {
                                runCatching { output.write(outBuf, 0, outLen) }
                            }
                        }
                    }
                    NativeDnsCore.ACTION_FORWARD_AI,
                    NativeDnsCore.ACTION_FORWARD_DEFAULT -> {
                        val reqCopy = inBuf.copyOf(readLen)
                        val useAi = (action == NativeDnsCore.ACTION_FORWARD_AI)
                        serviceScope.launch {
                            forwardAndReply(reqCopy, useAi, output)
                        }
                    }
                    NativeDnsCore.ACTION_DROP -> {
                        val h = warpSessionHandle
                        val sock = warpSocket
                        if (h != 0L && sock != null && readLen >= 20) {
                            val ipVer = (inBuf[0].toInt() ushr 4) and 0x0F
                            val curMode = repository.config.value.warpRoutingMode
                            val mode = if (curMode == WarpRoutingMode.GLOBAL || curMode == WarpRoutingMode.WARP_ONLY) 1 else 0
                            val shouldSend = when (ipVer) {
                                4 -> {
                                    val dstIp = ((inBuf[16].toInt() and 0xFF) shl 24) or
                                        ((inBuf[17].toInt() and 0xFF) shl 16) or
                                        ((inBuf[18].toInt() and 0xFF) shl 8) or
                                        (inBuf[19].toInt() and 0xFF)
                                    core.shouldRouteIpToWarp(dstIp, nowSec, mode)
                                }
                                6 -> mode == 1 && readLen >= 40
                                else -> false
                            }
                            if (shouldSend) {
                                val wgLen = WarpNative.encryptTransport(h, inBuf, readLen, outBuf)
                                if (wgLen > 0) {
                                    runCatching { sock.send(DatagramPacket(outBuf, wgLen)) }
                                }
                            }
                        }
                    }
                    else -> Unit
                }
            }
        } finally {
            runCatching { input.close() }
            runCatching { output.close() }
        }
    }

    private fun forwardAndReply(reqPacket: ByteArray, useAi: Boolean, output: FileOutputStream) {
        if (reqPacket.size < 28) return
        val version = (reqPacket[0].toInt() ushr 4) and 0x0F
        val ipHeaderLen = if (version == 4) (reqPacket[0].toInt() and 0x0F) * 4 else 40
        val dnsOffset = ipHeaderLen + 8
        if (reqPacket.size <= dnsOffset) return

        val dnsQuery = reqPacket.copyOfRange(dnsOffset, reqPacket.size)
        val cfg = repository.config.value
        val warpOnly = cfg.warpEnabled && cfg.warpRoutingMode == WarpRoutingMode.WARP_ONLY
        val upstream = if (useAi && !warpOnly) cfg.activeAiUpstream() else cfg.activeDefaultUpstream()

        val dnsResp = DohDotClient.forward(
            dnsQuery = dnsQuery,
            upstream = upstream,
            tlsFragmentEnabled = cfg.tlsFragmentEnabled,
            tlsFragmentSize = cfg.tlsFragmentSize,
            protectSocket = { protect(it) },
            protectDatagram = { protect(it) }
        ) ?: return

        // Cache response in C++17 LRU cache & update dynamic WARP split-routing table
        val (domain, qtype) = extractQuestion(dnsQuery)
        if (domain.isNotEmpty()) {
            val nowSec = System.currentTimeMillis() / 1000L
            val parsedTtl = extractMinTtl(dnsResp, defaultTtl = 60, maxTtl = 3600)
            if (parsedTtl > 0) {
                repository.core.cachePut(
                    domain = domain,
                    qtype = qtype,
                    qclass = 1,
                    dnsResp = dnsResp,
                    dnsRespLen = dnsResp.size,
                    ttlSec = parsedTtl,
                    nowSec = nowSec
                )
            }
            if (cfg.warpEnabled) {
                val added = repository.core.recordResolvedIps(domain, dnsResp, dnsResp.size, nowSec)
                if (added > 0 && cfg.warpRoutingMode == WarpRoutingMode.SPLIT) {
                    val answerIps = extractIpv4StringsFromAnswer(dnsResp)
                    var routeChanged = false
                    synchronized(dynamicWarpIps) {
                        for (ip in answerIps) {
                            if (dynamicWarpIps.size >= 256) break
                            val parts = ip.split('.')
                            if (parts.size == 4) {
                                val ipInt = (parts[0].toInt() shl 24) or
                                    (parts[1].toInt() shl 16) or
                                    (parts[2].toInt() shl 8) or
                                    parts[3].toInt()
                                if (repository.core.shouldRouteIpToWarp(ipInt, nowSec, 0)) {
                                    if (dynamicWarpIps.add(ip)) routeChanged = true
                                }
                            }
                        }
                    }
                    if (routeChanged) {
                        scheduleSplitRouteRefresh()
                    }
                }
            }
        }

        val replyPacket = wrapIpv4UdpReply(reqPacket, ipHeaderLen, dnsResp) ?: return
        synchronized(tunWriteLock) {
            runCatching { output.write(replyPacket) }
        }
    }

    private fun extractQuestion(dns: ByteArray): Pair<String, Int> {
        if (dns.size < 17) return "" to 0
        val sb = StringBuilder()
        var pos = 12
        while (pos < dns.size) {
            val len = dns[pos].toInt() and 0xFF
            if (len == 0) {
                pos++
                break
            }
            if ((len and 0xC0) != 0 || pos + 1 + len > dns.size) return "" to 0
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((dns[pos + 1 + i].toInt() and 0xFF).toChar().lowercaseChar())
            }
            pos += 1 + len
        }
        val qtype = if (pos + 2 <= dns.size) {
            ((dns[pos].toInt() and 0xFF) shl 8) or (dns[pos + 1].toInt() and 0xFF)
        } else 0
        return sb.toString() to qtype
    }

    private fun wrapIpv4UdpReply(req: ByteArray, ipHeaderLen: Int, dnsResp: ByteArray): ByteArray? {
        val version = (req[0].toInt() ushr 4) and 0x0F
        if (version != 4 || ipHeaderLen < 20) return null
        val udpLen = 8 + dnsResp.size
        val totalLen = 20 + udpLen
        if (totalLen > 65535) return null

        val out = ByteArray(totalLen)
        out[0] = 0x45
        out[2] = ((totalLen shr 8) and 0xFF).toByte()
        out[3] = (totalLen and 0xFF).toByte()
        out[8] = 64
        out[9] = 17
        // Reverse src/dst IP
        System.arraycopy(req, 16, out, 12, 4)
        System.arraycopy(req, 12, out, 16, 4)
        // IPv4 header checksum
        var sum = 0
        for (i in 0 until 20 step 2) {
            sum += ((out[i].toInt() and 0xFF) shl 8) or (out[i + 1].toInt() and 0xFF)
        }
        while ((sum shr 16) != 0) sum = (sum and 0xFFFF) + (sum shr 16)
        val cs = sum.inv() and 0xFFFF
        out[10] = ((cs shr 8) and 0xFF).toByte()
        out[11] = (cs and 0xFF).toByte()

        // Reverse UDP ports
        out[20] = req[ipHeaderLen + 2]
        out[21] = req[ipHeaderLen + 3]
        out[22] = req[ipHeaderLen]
        out[23] = req[ipHeaderLen + 1]
        out[24] = ((udpLen shr 8) and 0xFF).toByte()
        out[25] = (udpLen and 0xFF).toByte()
        System.arraycopy(dnsResp, 0, out, 28, dnsResp.size)
        return out
    }

    private fun stopTunnel() {
        stopWarpSession()
        packetJob?.cancel()
        packetJob = null
        serviceScope.coroutineContext.cancelChildren()
        runCatching { tunInterface?.close() }
        tunInterface = null
        runCatching { ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE) }
        repository.setVpnActive(false)
    }

    private fun buildNotification(): Notification {
        val mgr = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                getString(R.string.vpn_notification_channel),
                NotificationManager.IMPORTANCE_LOW
            )
            mgr.createNotificationChannel(ch)
        }
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_shield_tile)
            .setContentTitle(getString(R.string.vpn_notification_title))
            .setContentText(getString(R.string.vpn_notification_text))
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    override fun onDestroy() {
        unregisterNetworkCallback()
        stopTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                if (lastNetworkHandle != 0L && lastNetworkHandle != handle) {
                    lastNetworkHandle = handle
                    val cfg = repository.config.value
                    val pfd = tunInterface
                    if (cfg.warpEnabled && pfd != null) {
                        serviceScope.launch {
                            stopWarpSession()
                            startWarpSession(pfd)
                        }
                    }
                } else {
                    lastNetworkHandle = handle
                }
            }
        }
        networkCallback = cb
        runCatching { cm.registerNetworkCallback(req, cb) }
    }

    private fun unregisterNetworkCallback() {
        val cb = networkCallback ?: return
        networkCallback = null
        val cm = getSystemService(ConnectivityManager::class.java) ?: return
        runCatching { cm.unregisterNetworkCallback(cb) }
    }

    private fun extractMinTtl(dnsResp: ByteArray, defaultTtl: Int, maxTtl: Int): Int {
        if (dnsResp.size < 12) return defaultTtl
        val qdCount = ((dnsResp[4].toInt() and 0xFF) shl 8) or (dnsResp[5].toInt() and 0xFF)
        val anCount = ((dnsResp[6].toInt() and 0xFF) shl 8) or (dnsResp[7].toInt() and 0xFF)
        if (anCount == 0) return defaultTtl
        var offset = 12
        for (q in 0 until qdCount) {
            while (offset < dnsResp.size) {
                val len = dnsResp[offset].toInt() and 0xFF
                if (len == 0) {
                    offset += 1
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    offset += 2
                    break
                }
                offset += 1 + len
            }
            offset += 4
            if (offset > dnsResp.size) return defaultTtl
        }
        var minTtl = Int.MAX_VALUE
        var found = false
        for (a in 0 until anCount) {
            while (offset < dnsResp.size) {
                val len = dnsResp[offset].toInt() and 0xFF
                if (len == 0) {
                    offset += 1
                    break
                }
                if ((len and 0xC0) == 0xC0) {
                    offset += 2
                    break
                }
                offset += 1 + len
            }
            if (offset + 10 > dnsResp.size) break
            val ttlLong = ((dnsResp[offset + 4].toLong() and 0xFFL) shl 24) or
                ((dnsResp[offset + 5].toLong() and 0xFFL) shl 16) or
                ((dnsResp[offset + 6].toLong() and 0xFFL) shl 8) or
                (dnsResp[offset + 7].toLong() and 0xFFL)
            val rdLen = ((dnsResp[offset + 8].toInt() and 0xFF) shl 8) or (dnsResp[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLen > dnsResp.size) break
            offset += rdLen
            val ttl = ttlLong.coerceIn(0L, maxTtl.toLong()).toInt()
            if (!found || ttl < minTtl) {
                minTtl = ttl
                found = true
            }
        }
        return if (found) minTtl else defaultTtl
    }

    companion object {
        const val ACTION_START = "dev.shelt33r.veildns.START_VPN"
        const val ACTION_STOP = "dev.shelt33r.veildns.STOP_VPN"
        const val ACTION_RECONFIGURE = "dev.shelt33r.veildns.RECONFIGURE_VPN"
        private const val CHANNEL_ID = "veildns_vpn"
        private const val NOTIFICATION_ID = 1001

        // Public IPv4 space excluding 0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/3.
        private val GLOBAL_PUBLIC_IPV4_CIDRS: List<Pair<String, Int>> = listOf(
            "1.0.0.0" to 8, "2.0.0.0" to 7, "4.0.0.0" to 6, "8.0.0.0" to 7,
            "11.0.0.0" to 8, "12.0.0.0" to 6, "16.0.0.0" to 4, "32.0.0.0" to 3,
            "64.0.0.0" to 3, "96.0.0.0" to 6, "100.0.0.0" to 10, "100.128.0.0" to 9,
            "101.0.0.0" to 8, "102.0.0.0" to 7, "104.0.0.0" to 5, "112.0.0.0" to 4,
            "128.0.0.0" to 3, "160.0.0.0" to 5, "168.0.0.0" to 8, "169.0.0.0" to 9,
            "169.128.0.0" to 10, "169.192.0.0" to 11, "169.224.0.0" to 12, "169.240.0.0" to 13,
            "169.248.0.0" to 14, "169.252.0.0" to 15, "169.255.0.0" to 16,
            "170.0.0.0" to 7, "172.0.0.0" to 12, "172.32.0.0" to 11, "172.64.0.0" to 10,
            "172.128.0.0" to 9, "173.0.0.0" to 8, "174.0.0.0" to 7, "176.0.0.0" to 4,
            "192.0.0.0" to 9, "192.128.0.0" to 11, "192.160.0.0" to 13, "192.169.0.0" to 16,
            "192.170.0.0" to 15, "192.172.0.0" to 14, "192.176.0.0" to 12, "192.192.0.0" to 10,
            "193.0.0.0" to 8, "194.0.0.0" to 7, "196.0.0.0" to 6, "200.0.0.0" to 5,
            "208.0.0.0" to 4
        )
    }
}
