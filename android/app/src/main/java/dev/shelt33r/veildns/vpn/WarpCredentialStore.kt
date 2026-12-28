package dev.shelt33r.veildns.vpn

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import dev.shelt33r.veildns.data.VeilDefaults
import org.json.JSONObject
import java.security.KeyStore
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class WarpCredentials(
    val privateKeyB64: String,
    val publicKeyB64: String,
    val clientId: String,
    val token: String,
    val reservedB64: String,
    val peerPublicKeyB64: String,
    val endpointHost: String,
    val endpointPort: Int,
    val assignedIpv4: String,
    val assignedIpv6: String
) {
    fun privateKeyBytes(): ByteArray = Base64.getDecoder().decode(privateKeyB64)
    fun peerPublicKeyBytes(): ByteArray = Base64.getDecoder().decode(peerPublicKeyB64)
    fun reservedBytes(): ByteArray =
        if (reservedB64.isBlank()) byteArrayOf(0, 0, 0)
        else Base64.getDecoder().decode(reservedB64).let {
            if (it.size >= 3) it.copyOf(3) else byteArrayOf(0, 0, 0)
        }
}

/**
 * Stores Cloudflare WARP WireGuard credentials encrypted with Android Keystore AES-256-GCM.
 */
class WarpCredentialStore(context: Context) {
    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun load(): WarpCredentials? = runCatching {
        val ivB64 = prefs.getString(KEY_IV, null) ?: return null
        val ctB64 = prefs.getString(KEY_CT, null) ?: return null
        val key = getOrCreateSecretKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val iv = Base64.getDecoder().decode(ivB64)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        val plain = cipher.doFinal(Base64.getDecoder().decode(ctB64))
        val obj = JSONObject(String(plain, Charsets.UTF_8))
        WarpCredentials(
            privateKeyB64 = obj.getString("priv"),
            publicKeyB64 = obj.getString("pub"),
            clientId = obj.getString("clientId"),
            token = obj.optString("token", ""),
            reservedB64 = obj.optString("reserved", ""),
            peerPublicKeyB64 = obj.getString("peerPub"),
            endpointHost = obj.optString("host", VeilDefaults.WARP_DEFAULT_ENDPOINT),
            endpointPort = obj.optInt("port", VeilDefaults.WARP_DEFAULT_PORT),
            assignedIpv4 = obj.optString("v4", "172.16.0.2"),
            assignedIpv6 = obj.optString("v6", "")
        )
    }.getOrNull()

    fun save(creds: WarpCredentials): Boolean = runCatching {
        val obj = JSONObject().apply {
            put("priv", creds.privateKeyB64)
            put("pub", creds.publicKeyB64)
            put("clientId", creds.clientId)
            put("token", creds.token)
            put("reserved", creds.reservedB64)
            put("peerPub", creds.peerPublicKeyB64)
            put("host", creds.endpointHost)
            put("port", creds.endpointPort)
            put("v4", creds.assignedIpv4)
            put("v6", creds.assignedIpv6)
        }
        val key = getOrCreateSecretKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val ct = cipher.doFinal(obj.toString().toByteArray(Charsets.UTF_8))
        val iv = cipher.iv
        prefs.edit()
            .putString(KEY_IV, Base64.getEncoder().encodeToString(iv))
            .putString(KEY_CT, Base64.getEncoder().encodeToString(ct))
            .apply()
        true
    }.getOrDefault(false)

    fun clear() {
        prefs.edit().clear().apply()
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val gen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        gen.init(
            KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build()
        )
        return gen.generateKey()
    }

    private companion object {
        const val PREFS_NAME = "veildns_warp_creds"
        const val KEY_IV = "iv"
        const val KEY_CT = "ct"
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val KEY_ALIAS = "veildns_warp_aes_key"
    }
}
