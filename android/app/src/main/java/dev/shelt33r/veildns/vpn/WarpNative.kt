package dev.shelt33r.veildns.vpn

object WarpNative {
    private val loaded: Boolean = try {
        System.loadLibrary("veildns_native")
        true
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    val isAvailable: Boolean get() = loaded

    fun generateKeypair(): Pair<ByteArray, ByteArray>? {
        if (!loaded) return null
        val both = nativeGenerateKeypair() ?: return null
        if (both.size != 64) return null
        return both.copyOfRange(0, 32) to both.copyOfRange(32, 64)
    }

    fun createSession(privKey: ByteArray, peerPubKey: ByteArray, reserved3: ByteArray): Long =
        if (loaded) nativeCreateSession(privKey, peerPubKey, reserved3) else 0L

    fun destroySession(handle: Long) {
        if (loaded && handle != 0L) nativeDestroySession(handle)
    }

    fun buildHandshakeInit(handle: Long, outPacket: ByteArray): Int =
        if (loaded && handle != 0L) nativeBuildHandshakeInit(handle, outPacket) else 0

    fun processHandshakeResp(handle: Long, inPacket: ByteArray, inLen: Int): Boolean =
        loaded && handle != 0L && nativeProcessHandshakeResp(handle, inPacket, inLen)

    fun encryptTransport(handle: Long, inIp: ByteArray, inLen: Int, outPacket: ByteArray): Int =
        if (loaded && handle != 0L) nativeEncryptTransport(handle, inIp, inLen, outPacket) else 0

    fun decryptTransport(handle: Long, inPacket: ByteArray, inLen: Int, outIp: ByteArray): Int =
        if (loaded && handle != 0L) nativeDecryptTransport(handle, inPacket, inLen, outIp) else -1

    fun buildKeepalive(handle: Long, outPacket: ByteArray): Int =
        if (loaded && handle != 0L) nativeBuildKeepalive(handle, outPacket) else 0

    fun isEstablished(handle: Long): Boolean =
        loaded && handle != 0L && nativeIsEstablished(handle)

    private external fun nativeGenerateKeypair(): ByteArray?
    private external fun nativeCreateSession(privKey: ByteArray, peerPubKey: ByteArray, reserved3: ByteArray): Long
    private external fun nativeDestroySession(handle: Long)
    private external fun nativeBuildHandshakeInit(handle: Long, outPacket: ByteArray): Int
    private external fun nativeProcessHandshakeResp(handle: Long, inPacket: ByteArray, inLen: Int): Boolean
    private external fun nativeEncryptTransport(handle: Long, inIp: ByteArray, inLen: Int, outPacket: ByteArray): Int
    private external fun nativeDecryptTransport(handle: Long, inPacket: ByteArray, inLen: Int, outIp: ByteArray): Int
    private external fun nativeBuildKeepalive(handle: Long, outPacket: ByteArray): Int
    private external fun nativeIsEstablished(handle: Long): Boolean
}
