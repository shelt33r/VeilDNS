package dev.shelt33r.veildns.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import dev.shelt33r.veildns.MainActivity
import dev.shelt33r.veildns.R
import dev.shelt33r.veildns.data.VeilDefaults
import dev.shelt33r.veildns.data.VeilRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream

class VeilVpnService : VpnService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    @Volatile
    private var tunInterface: ParcelFileDescriptor? = null
    private var packetJob: Job? = null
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
        startForeground(NOTIFICATION_ID, buildNotification())
        startTunnel()
        return START_STICKY
    }

    private fun startTunnel() {
        if (tunInterface != null) return
        val cfg = repository.config.value

        val builder = Builder()
            .setSession("VeilDNS")
            .setMtu(1500)
            .addAddress(VeilDefaults.TUNNEL_LOCAL_IP, 32)
            .addDnsServer(VeilDefaults.TUNNEL_DNS_IP)
            // Intercept ONLY the virtual DNS IP to keep battery usage minimal.
            .addRoute(VeilDefaults.TUNNEL_DNS_IP, 32)

        runCatching { builder.addDisallowedApplication(packageName) }
        cfg.excludedPackages.forEach { pkg ->
            runCatching { builder.addDisallowedApplication(pkg) }
        }

        val pfd = builder.establish() ?: run {
            repository.setVpnActive(false)
            stopSelf()
            return
        }
        tunInterface = pfd
        repository.setVpnActive(true)

        packetJob = serviceScope.launch {
            runPacketLoop(pfd)
        }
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
                            synchronized(output) {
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
        val upstream = if (useAi) cfg.activeAiUpstream() else cfg.activeDefaultUpstream()

        val dnsResp = DohDotClient.forward(
            dnsQuery = dnsQuery,
            upstream = upstream,
            tlsFragmentEnabled = cfg.tlsFragmentEnabled,
            tlsFragmentSize = cfg.tlsFragmentSize,
            protectSocket = { protect(it) },
            protectDatagram = { protect(it) }
        ) ?: return

        // Cache response in C++17 LRU cache (best-effort domain extraction from qname)
        val (domain, qtype) = extractQuestion(dnsQuery)
        if (domain.isNotEmpty()) {
            repository.core.cachePut(
                domain = domain,
                qtype = qtype,
                qclass = 1,
                dnsResp = dnsResp,
                dnsRespLen = dnsResp.size,
                ttlSec = 120,
                nowSec = System.currentTimeMillis() / 1000L
            )
        }

        val replyPacket = wrapIpv4UdpReply(reqPacket, ipHeaderLen, dnsResp) ?: return
        synchronized(output) {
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
        packetJob?.cancel()
        packetJob = null
        runCatching { tunInterface?.close() }
        tunInterface = null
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
        stopTunnel()
        serviceScope.cancel()
        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "dev.shelt33r.veildns.START_VPN"
        const val ACTION_STOP = "dev.shelt33r.veildns.STOP_VPN"
        private const val CHANNEL_ID = "veildns_vpn"
        private const val NOTIFICATION_ID = 1001
    }
}
