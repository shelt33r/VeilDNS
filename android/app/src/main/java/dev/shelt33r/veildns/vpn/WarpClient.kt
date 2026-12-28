package dev.shelt33r.veildns.vpn

import dev.shelt33r.veildns.data.VeilDefaults
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Base64
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Lightweight Cloudflare WARP registration & WireGuard tunnel controller.
 * Zero-Overhead: does nothing unless explicitly started.
 */
object WarpClient {
    private const val REG_URL = "https://api.cloudflareclient.com/v0a2158/reg"
    private const val TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
    private const val DEFAULT_PEER_PUB = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

    fun registerNewAccount(): Result<WarpCredentials> = runCatching {
        val kp = WarpNative.generateKeypair()
            ?: error("Native Curve25519 keygen unavailable")
        val privB64 = Base64.getEncoder().encodeToString(kp.first)
        val pubB64 = Base64.getEncoder().encodeToString(kp.second)

        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        val body = JSONObject().apply {
            put("key", pubB64)
            put("install_id", "")
            put("fcm_token", "")
            put("tos", iso)
            put("model", "Android")
            put("serial_number", "")
            put("locale", "en_US")
        }.toString()

        val conn = (URL(REG_URL).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 8000
            readTimeout = 8000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("User-Agent", "okhttp/3.12.1")
        }

        val respText = try {
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            val code = conn.responseCode
            if (code !in 200..299) {
                error("WARP API HTTP $code")
            }
            conn.inputStream.bufferedReader().use { it.readText() }
        } finally {
            conn.disconnect()
        }

        val root = JSONObject(respText)
        val clientId = root.optString("id", "")
        val token = root.optString("token", "")
        val cfg = root.optJSONObject("config") ?: error("Missing WARP config")

        val reservedBytes = ByteArray(3)
        val clientIdArr = cfg.optJSONArray("client_id")
        if (clientIdArr != null && clientIdArr.length() >= 3) {
            for (i in 0 until 3) {
                reservedBytes[i] = (clientIdArr.optInt(i, 0) and 0xFF).toByte()
            }
        }
        val reservedB64 = Base64.getEncoder().encodeToString(reservedBytes)

        val peer = cfg.optJSONArray("peers")?.optJSONObject(0)
        val peerPub = peer?.optString("public_key", DEFAULT_PEER_PUB).takeUnless { it.isNullOrBlank() }
            ?: DEFAULT_PEER_PUB
        val ep = peer?.optJSONObject("endpoint")
        val rawHost = ep?.optString("host", "").orEmpty()
        val parsedHost = rawHost.substringBefore(':').ifBlank { VeilDefaults.WARP_DEFAULT_ENDPOINT }
        val parsedPort = rawHost.substringAfter(':', "").toIntOrNull()
            ?: VeilDefaults.WARP_DEFAULT_PORT

        val addrs = cfg.optJSONObject("interface")?.optJSONObject("addresses")
        val v4 = addrs?.optString("v4", "172.16.0.2").orEmpty().ifBlank { "172.16.0.2" }
        val v6 = addrs?.optString("v6", "").orEmpty()

        WarpCredentials(
            privateKeyB64 = privB64,
            publicKeyB64 = pubB64,
            clientId = clientId,
            token = token,
            reservedB64 = reservedB64,
            peerPublicKeyB64 = peerPub,
            endpointHost = parsedHost,
            endpointPort = parsedPort,
            assignedIpv4 = v4,
            assignedIpv6 = v6
        )
    }

    /**
     * Fetches the nearest Cloudflare PoP code (e.g. "WAW", "FRA", "AMS") on demand.
     */
    fun fetchNearestColo(): String = runCatching {
        val conn = (URL(TRACE_URL).openConnection() as HttpURLConnection).apply {
            connectTimeout = 4000
            readTimeout = 4000
            setRequestProperty("User-Agent", "VeilDNS/1.0")
        }
        try {
            if (conn.responseCode !in 200..299) return@runCatching ""
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            text.lineSequence()
                .firstOrNull { it.startsWith("colo=") }
                ?.substringAfter('=')
                ?.trim()
                .orEmpty()
        } finally {
            conn.disconnect()
        }
    }.getOrDefault("")

    /**
     * Performs a WireGuard Noise_IKpsk2 handshake over a protected UDP socket.
     * Returns (sessionHandle, socket) on success.
     */
    fun performHandshake(
        creds: WarpCredentials,
        protectSocket: (DatagramSocket) -> Unit
    ): Result<Pair<Long, DatagramSocket>> = runCatching {
        val handle = WarpNative.createSession(
            creds.privateKeyBytes(),
            creds.peerPublicKeyBytes(),
            creds.reservedBytes()
        )
        if (handle == 0L) error("Failed to create WireGuard session")

        val socket = DatagramSocket()
        try {
            protectSocket(socket)
            socket.soTimeout = 4000
            val addr = InetAddress.getByName(creds.endpointHost)
            socket.connect(InetSocketAddress(addr, creds.endpointPort))

            val initBuf = ByteArray(148)
            val initLen = WarpNative.buildHandshakeInit(handle, initBuf)
            if (initLen != 148) error("Failed to build WireGuard handshake init")

            socket.send(DatagramPacket(initBuf, initLen))

            val respBuf = ByteArray(256)
            val respPkt = DatagramPacket(respBuf, respBuf.size)
            socket.receive(respPkt)
            if (!WarpNative.processHandshakeResp(handle, respBuf, respPkt.length)) {
                error("WireGuard handshake response rejected")
            }
            handle to socket
        } catch (t: Throwable) {
            runCatching { socket.close() }
            WarpNative.destroySession(handle)
            throw t
        }
    }
}
