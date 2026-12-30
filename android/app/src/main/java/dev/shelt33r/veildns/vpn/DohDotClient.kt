package dev.shelt33r.veildns.vpn

import dev.shelt33r.veildns.data.DiagnosticResult
import dev.shelt33r.veildns.data.DnsUpstream
import dev.shelt33r.veildns.data.PortTestResult
import dev.shelt33r.veildns.data.UpstreamProtocol
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.FilterOutputStream
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object DohDotClient {
    private const val CONNECT_TIMEOUT_MS = 3000
    private const val READ_TIMEOUT_MS = 3000

    fun forward(
        dnsQuery: ByteArray,
        upstream: DnsUpstream,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int,
        protectSocket: ((Socket) -> Unit)? = null,
        protectDatagram: ((DatagramSocket) -> Unit)? = null
    ): ByteArray? = runCatching {
        when (upstream.protocol) {
            UpstreamProtocol.DOH -> forwardDoh(dnsQuery, upstream, tlsFragmentEnabled, tlsFragmentSize, protectSocket)
            UpstreamProtocol.DOT -> forwardDot(dnsQuery, upstream, tlsFragmentEnabled, tlsFragmentSize, protectSocket)
            UpstreamProtocol.SYSTEM -> forwardUdp53(dnsQuery, upstream.bootstrapIp.ifBlank { "1.1.1.1" }, protectDatagram)
        }
    }.getOrNull()

    private fun openTlsSocket(
        host: String,
        port: Int,
        bootstrapIp: String,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int,
        protectSocket: ((Socket) -> Unit)?
    ): SSLSocket {
        val rawSocket = Socket()
        var sslSocket: SSLSocket? = null
        return try {
            protectSocket?.invoke(rawSocket)
            val connectHost = bootstrapIp.trim().ifEmpty { host }
            rawSocket.connect(InetSocketAddress(connectHost, port), CONNECT_TIMEOUT_MS)
            rawSocket.soTimeout = READ_TIMEOUT_MS
            rawSocket.tcpNoDelay = true

            val transportSocket: Socket = if (tlsFragmentEnabled && tlsFragmentSize > 0) {
                FragmentingSocket(rawSocket, tlsFragmentSize)
            } else {
                rawSocket
            }

            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            sslSocket = sslFactory.createSocket(transportSocket, host, port, true) as SSLSocket
            val params = sslSocket.sslParameters
            params.serverNames = listOf(SNIHostName(host))
            params.endpointIdentificationAlgorithm = "HTTPS"
            sslSocket.sslParameters = params
            sslSocket.soTimeout = READ_TIMEOUT_MS
            sslSocket.startHandshake()
            sslSocket
        } catch (t: Throwable) {
            runCatching { sslSocket?.close() }
            runCatching { rawSocket.close() }
            throw t
        }
    }

    private fun forwardDoh(
        dnsQuery: ByteArray,
        upstream: DnsUpstream,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int,
        protectSocket: ((Socket) -> Unit)?
    ): ByteArray? {
        val uri = URI(upstream.endpoint)
        val host = uri.host ?: return null
        val port = if (uri.port > 0) uri.port else upstream.port.coerceIn(1, 65535)
        val path = buildString {
            append(uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/dns-query")
            if (!uri.rawQuery.isNullOrEmpty()) {
                append('?').append(uri.rawQuery)
            }
        }

        openTlsSocket(host, port, upstream.bootstrapIp, tlsFragmentEnabled, tlsFragmentSize, protectSocket).use { socket ->
            val out = socket.outputStream
            val header = buildString {
                append("POST ").append(path).append(" HTTP/1.1\r\n")
                append("Host: ").append(host).append("\r\n")
                append("Content-Type: application/dns-message\r\n")
                append("Accept: application/dns-message\r\n")
                append("Content-Length: ").append(dnsQuery.size).append("\r\n")
                append("Connection: close\r\n\r\n")
            }
            out.write(header.toByteArray(Charsets.US_ASCII))
            out.write(dnsQuery)
            out.flush()

            val input = BufferedInputStream(socket.inputStream)
            val headerBytes = ByteArrayOutputStream()
            var prev3 = -1; var prev2 = -1; var prev1 = -1
            while (true) {
                val b = input.read()
                if (b == -1) return null
                headerBytes.write(b)
                if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) {
                    break
                }
                prev3 = prev2; prev2 = prev1; prev1 = b
                if (headerBytes.size() > 16384) return null
            }

            val statusAndHeaders = headerBytes.toString(Charsets.US_ASCII.name())
            val firstLine = statusAndHeaders.lineSequence().firstOrNull() ?: return null
            val statusParts = firstLine.trim().split(Regex("\\s+"), limit = 3)
            if (statusParts.size < 2 || !statusParts[0].startsWith("HTTP/") || statusParts[1] != "200") return null

            val contentLength = statusAndHeaders.lineSequence()
                .firstOrNull { it.startsWith("content-length:", ignoreCase = true) }
                ?.substringAfter(':')?.trim()?.toIntOrNull()

            return if (contentLength != null && contentLength > 0) {
                if (contentLength > 65536) return null
                val body = ByteArray(contentLength)
                DataInputStream(input).readFully(body)
                body
            } else {
                val out = ByteArrayOutputStream()
                val buf = ByteArray(4096)
                while (true) {
                    val read = input.read(buf)
                    if (read < 0) break
                    if (out.size() + read > 65536) return null
                    out.write(buf, 0, read)
                }
                out.toByteArray()
            }
        }
    }

    private fun forwardDot(
        dnsQuery: ByteArray,
        upstream: DnsUpstream,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int,
        protectSocket: ((Socket) -> Unit)?
    ): ByteArray? {
        val rawEndpoint = upstream.endpoint.removePrefix("tls://").removePrefix("https://")
        val host = rawEndpoint.substringBefore('/').substringBefore(':')
        val port = if (upstream.port in 1..65535) upstream.port else 853
        if (host.isBlank()) return null

        openTlsSocket(host, port, upstream.bootstrapIp, tlsFragmentEnabled, tlsFragmentSize, protectSocket).use { socket ->
            val out = socket.outputStream
            val frame = ByteArray(2 + dnsQuery.size)
            frame[0] = ((dnsQuery.size shr 8) and 0xFF).toByte()
            frame[1] = (dnsQuery.size and 0xFF).toByte()
            System.arraycopy(dnsQuery, 0, frame, 2, dnsQuery.size)
            out.write(frame)
            out.flush()

            val din = DataInputStream(BufferedInputStream(socket.inputStream))
            val len = din.readUnsignedShort()
            if (len <= 0 || len > 4096) return null
            val resp = ByteArray(len)
            din.readFully(resp)
            return resp
        }
    }

    private fun forwardUdp53(
        dnsQuery: ByteArray,
        serverIp: String,
        protectDatagram: ((DatagramSocket) -> Unit)?
    ): ByteArray? {
        DatagramSocket().use { socket ->
            protectDatagram?.invoke(socket)
            socket.soTimeout = READ_TIMEOUT_MS
            val addr = InetAddress.getByName(serverIp)
            socket.send(DatagramPacket(dnsQuery, dnsQuery.size, addr, 53))
            val recvBuf = ByteArray(1500)
            val resp = DatagramPacket(recvBuf, recvBuf.size)
            socket.receive(resp)
            return recvBuf.copyOf(resp.length)
        }
    }

    fun testPorts(upstream: DnsUpstream): List<PortTestResult> {
        val uri = runCatching { URI(upstream.endpoint) }.getOrNull()
        val host = upstream.bootstrapIp.trim().ifEmpty {
            uri?.host ?: upstream.endpoint.removePrefix("tls://").substringBefore('/').substringBefore(':')
        }
        return listOf(443, 8443, 853).map { port ->
            val start = System.currentTimeMillis()
            val ok = runCatching {
                Socket().use { s ->
                    s.connect(InetSocketAddress(host, port), 2500)
                }
                true
            }.getOrDefault(false)
            PortTestResult(
                port = port,
                host = host,
                reachable = ok,
                latencyMs = System.currentTimeMillis() - start
            )
        }
    }

    fun diagnose(
        upstream: DnsUpstream,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int
    ): DiagnosticResult {
        val start = System.currentTimeMillis()
        val query = buildTestQuery("chatgpt.com")
        val resp = forward(query, upstream, tlsFragmentEnabled, tlsFragmentSize)
        val ms = System.currentTimeMillis() - start
        return if (resp != null && resp.size >= 12) {
            DiagnosticResult(ok = true, summary = "${upstream.name} OK (${resp.size} B)", latencyMs = ms)
        } else {
            DiagnosticResult(ok = false, summary = "${upstream.name} unreachable", latencyMs = ms)
        }
    }

    fun pingServer(
        upstream: DnsUpstream,
        tlsFragmentEnabled: Boolean,
        tlsFragmentSize: Int
    ): Long? {
        if (upstream.protocol == UpstreamProtocol.SYSTEM) return null
        val start = System.currentTimeMillis()
        val query = buildTestQuery("chatgpt.com")
        val resp = forward(query, upstream, tlsFragmentEnabled, tlsFragmentSize)
        return if (resp != null && resp.size >= 12) {
            (System.currentTimeMillis() - start).coerceAtLeast(1L)
        } else {
            null
        }
    }

    private fun buildTestQuery(domain: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
        domain.split('.').forEach { label ->
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(byteArrayOf(0x00, 0x00, 0x01, 0x00, 0x01))
        return out.toByteArray()
    }

    /**
     * Wraps a TCP socket so the first TLS ClientHello record is fragmented into small
     * TCP segments (default 3 bytes) to defeat SNI-based DPI inspection.
     */
    private class FragmentingSocket(
        private val delegate: Socket,
        private val chunkSize: Int
    ) : Socket() {
        private var fragmentedOnce = false

        override fun getInputStream() = delegate.inputStream
        override fun getOutputStream(): OutputStream {
            val base = delegate.outputStream
            return object : FilterOutputStream(base) {
                override fun write(b: ByteArray, off: Int, len: Int) {
                    if (!fragmentedOnce && len >= 6 &&
                        b[off] == 0x16.toByte() &&
                        b[off + 1] == 0x03.toByte() &&
                        b[off + 5] == 0x01.toByte()
                    ) {
                        fragmentedOnce = true
                        var pos = off
                        val end = off + len
                        while (pos < end) {
                            val step = minOf(chunkSize, end - pos)
                            out.write(b, pos, step)
                            out.flush()
                            pos += step
                        }
                    } else {
                        out.write(b, off, len)
                        out.flush()
                    }
                }
            }
        }

        override fun isConnected() = delegate.isConnected
        override fun isClosed() = delegate.isClosed
        override fun getInetAddress(): InetAddress = delegate.inetAddress
        override fun getPort() = delegate.port
        override fun getLocalPort() = delegate.localPort
        override fun getLocalAddress(): InetAddress = delegate.localAddress
        override fun setSoTimeout(timeout: Int) { delegate.soTimeout = timeout }
        override fun getSoTimeout() = delegate.soTimeout
        override fun setTcpNoDelay(on: Boolean) { delegate.tcpNoDelay = on }
        override fun getTcpNoDelay() = delegate.tcpNoDelay
        override fun close() = delegate.close()
    }
}
