package com.shik.desktop.protocol

import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * رمزنگاری شیک دسکتاپ — دقیقاً هم‌قالب نسخه اندروید:
 * پاکت QR، کلید جلسه، اثبات‌های دست‌دهی و رمزنگاری تکه‌های فایل.
 * این فایل معادل CryptoUtils و TransferSessionCrypto و TransferChunkCrypto موبایل است.
 */

const val MIN_PASSWORD_LENGTH = 8

private fun pbkdf2(password: CharArray, salt: ByteArray, iterations: Int): ByteArray {
    val spec = PBEKeySpec(password, salt, iterations, 256)
    return try {
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    } finally {
        spec.clearPassword()
    }
}

/** اطلاعات اتصال داخل QR (بعد از رمزگشایی). معادل ShikConnectionPayload اندروید. */
data class ShikConnectionPayload(
    val ssid: String,
    val wifiPassword: String,
    val wifiSecurityMode: String,
    val ipAddress: String,
    val port: Int,
    val receiverUsername: String,
    val issuedAtEpochSeconds: Long,
    val nonce: String,
    val receiverAvatarId: String = "blue",
    val lanIpAddress: String? = null,
    val lanPort: Int = 0,
    val routeHint: String = "Local Hotspot",
    val wifiLinkMbps: Int = 0
) {
    init {
        require(ssid.isNotBlank() && ssid.length <= 32)
        require(wifiPassword.length in 8..63 && wifiPassword.all { it.code in 0x20..0x7E })
        require(wifiSecurityMode == WIFI_SECURITY_WPA2 || wifiSecurityMode == WIFI_SECURITY_WPA3)
        require(isPrivateIpv4(ipAddress)) { "Receiver IP must be an RFC1918 private IPv4 address." }
        if (!lanIpAddress.isNullOrBlank()) {
            require(isPrivateIpv4(lanIpAddress)) { "Receiver LAN IP must be an RFC1918 private IPv4 address." }
        }
        require(port in 1..65535)
        require(lanPort in 0..65535)
        require(receiverUsername.isNotBlank() && receiverUsername.length <= 64)
        require(issuedAtEpochSeconds > 0L)
        val nonceBytes = Base64.getDecoder().decode(nonce)
        require(nonceBytes.size == 24) { "Nonce must contain 192 random bits." }
        nonceBytes.fill(0)
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("ssid", ssid)
        put("wifiPassword", wifiPassword)
        put("wifiSecurityMode", wifiSecurityMode)
        put("ipAddress", ipAddress)
        put("port", port)
        put("receiverUsername", receiverUsername)
        put("issuedAt", issuedAtEpochSeconds)
        put("nonce", nonce)
        put("receiverAvatarId", receiverAvatarId.take(24).ifBlank { "blue" })
        if (!lanIpAddress.isNullOrBlank()) {
            put("lanIpAddress", lanIpAddress)
            put("lanPort", if (lanPort in 1..65535) lanPort else port)
        }
        put("routeHint", routeHint.take(40))
        if (wifiLinkMbps > 0) put("wifiLinkMbps", wifiLinkMbps)
        put("version", 1)
    }

    companion object {
        const val WIFI_SECURITY_WPA2 = "wpa2-psk"
        const val WIFI_SECURITY_WPA3 = "wpa3-sae"

        fun isPrivateIpv4(address: String): Boolean {
            val octets = address.split('.')
            if (octets.size != 4) return false
            val parts = octets.map { it.toIntOrNull() ?: return false }
            if (parts.any { it !in 0..255 }) return false
            return parts[0] == 10 ||
                (parts[0] == 172 && parts[1] in 16..31) ||
                (parts[0] == 192 && parts[1] == 168)
        }

        fun fromJson(json: JSONObject): ShikConnectionPayload {
            require(json.optInt("version") == 1) { "Unsupported QR payload version." }
            val lanIp = json.optString("lanIpAddress", "").takeIf { it.isNotBlank() && isPrivateIpv4(it) }
            val lanPort = json.optInt("lanPort", 0).takeIf { it in 1..65535 } ?: 0
            return ShikConnectionPayload(
                ssid = json.getString("ssid"),
                wifiPassword = json.getString("wifiPassword"),
                wifiSecurityMode = json.getString("wifiSecurityMode"),
                ipAddress = json.getString("ipAddress"),
                port = json.getInt("port"),
                receiverUsername = json.getString("receiverUsername"),
                issuedAtEpochSeconds = json.getLong("issuedAt"),
                nonce = json.getString("nonce"),
                receiverAvatarId = json.optString("receiverAvatarId", "blue").ifBlank { "blue" },
                lanIpAddress = lanIp,
                lanPort = lanPort,
                routeHint = json.optString("routeHint", "Local Hotspot").ifBlank { "Local Hotspot" },
                wifiLinkMbps = json.optInt("wifiLinkMbps", 0).coerceAtLeast(0)
            )
        }
    }
}

/** پاکت رمزنگاری‌شده QR. رمز اتصال کاربر هرگز داخل آن نیست. معادل CryptoUtils اندروید. */
object QrEnvelope {
    private const val ITERATIONS = 80_000
    private const val TAG_BITS = 128
    private const val MAX_AGE_SECONDS = 180L
    private const val MAX_FUTURE_SKEW_SECONDS = 30L
    private const val MAX_ENVELOPE_CHARS = 4_000
    private const val MAX_CIPHERTEXT_BYTES = 2_500
    private val AAD = "SHIK-QR-v1".toByteArray(Charsets.UTF_8)

    fun encrypt(payload: ShikConnectionPayload, userPassword: CharArray): String {
        val random = SecureRandom()
        val salt = ByteArray(16).also(random::nextBytes)
        val iv = ByteArray(12).also(random::nextBytes)
        try {
            require(userPassword.size >= MIN_PASSWORD_LENGTH) { "رمز اتصال باید حداقل ۸ نویسه باشد." }
            val key = SecretKeySpec(pbkdf2(userPassword, salt, ITERATIONS), "AES")
            val plaintext = payload.toJson().toString().toByteArray(Charsets.UTF_8)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            cipher.updateAAD(AAD)
            val encrypted = cipher.doFinal(plaintext)
            plaintext.fill(0)
            return JSONObject().apply {
                put("magic", "SHIK")
                put("version", 1)
                put("salt", Base64.getEncoder().encodeToString(salt))
                put("iv", Base64.getEncoder().encodeToString(iv))
                put("ciphertext", Base64.getEncoder().encodeToString(encrypted))
            }.toString().also { require(it.length <= MAX_ENVELOPE_CHARS) }
        } finally {
            userPassword.fill('\u0000')
            salt.fill(0)
            iv.fill(0)
        }
    }

    fun decrypt(
        envelope: String,
        userPassword: CharArray,
        nowEpochSeconds: Long = System.currentTimeMillis() / 1000
    ): ShikConnectionPayload {
        try {
            require(userPassword.size >= MIN_PASSWORD_LENGTH) { "رمز اتصال باید حداقل ۸ نویسه باشد." }
            val trimmed = envelope.trim()
            require(trimmed.length in 1..MAX_ENVELOPE_CHARS) { "متن QR معتبر نیست." }
            val json = JSONObject(trimmed)
            require(json.getString("magic") == "SHIK" && json.getInt("version") == 1) { "این QR شیک نیست." }
            val salt = Base64.getDecoder().decode(json.getString("salt"))
            val iv = Base64.getDecoder().decode(json.getString("iv"))
            val ciphertext = Base64.getDecoder().decode(json.getString("ciphertext"))
            require(salt.size == 16 && iv.size == 12 && ciphertext.size in 17..MAX_CIPHERTEXT_BYTES) {
                "فیلدهای رمزنگاری QR معتبر نیستند."
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val key = SecretKeySpec(pbkdf2(userPassword, salt, ITERATIONS), "AES")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
            cipher.updateAAD(AAD)
            val plaintext = cipher.doFinal(ciphertext)
            val payload = ShikConnectionPayload.fromJson(JSONObject(String(plaintext, Charsets.UTF_8)))
            plaintext.fill(0)
            require(isFresh(payload, nowEpochSeconds)) { "QR منقضی شده یا ساعت دستگاه‌ها هماهنگ نیست." }
            return payload
        } finally {
            userPassword.fill('\u0000')
        }
    }

    fun isFresh(payload: ShikConnectionPayload, nowEpochSeconds: Long = System.currentTimeMillis() / 1000): Boolean {
        val age = nowEpochSeconds - payload.issuedAtEpochSeconds
        return age in -MAX_FUTURE_SKEW_SECONDS..MAX_AGE_SECONDS
    }
}

/** کلید جلسه و اثبات‌های دست‌دهی. معادل TransferSessionCrypto اندروید. */
object SessionCrypto {
    private const val ITERATIONS = 60_000
    private const val CLIENT_LABEL = "SHIK-TCP-v3-CLIENT"
    private const val SERVER_LABEL = "SHIK-TCP-v3-SERVER"
    const val CHALLENGE_BYTES = 32

    fun deriveSessionKey(password: CharArray, nonceBase64: String): ByteArray {
        var salt: ByteArray? = null
        try {
            require(password.size >= MIN_PASSWORD_LENGTH) { "رمز اتصال باید حداقل ۸ نویسه باشد." }
            salt = Base64.getDecoder().decode(nonceBase64)
            require(salt.size == 24) { "Invalid Shik session nonce." }
            return pbkdf2(password, salt, ITERATIONS)
        } finally {
            password.fill('\u0000')
            salt?.fill(0)
        }
    }

    fun clientProof(sessionKey: ByteArray, nonce: ByteArray, challenge: ByteArray): ByteArray =
        hmac(sessionKey, CLIENT_LABEL.toByteArray(Charsets.UTF_8) + nonce + challenge)

    fun serverProof(sessionKey: ByteArray, nonce: ByteArray, challenge: ByteArray): ByteArray =
        hmac(sessionKey, SERVER_LABEL.toByteArray(Charsets.UTF_8) + nonce + challenge)

    fun constantTimeEquals(expected: ByteArray, actual: ByteArray): Boolean =
        MessageDigest.isEqual(expected, actual)

    private fun hmac(key: ByteArray, message: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        val result = mac.doFinal(message)
        message.fill(0)
        return result
    }
}

/**
 * رمزنگاری هر تکه فایل با AES-256-GCM و IV جدا.
 * AAD دقیقاً مثل اندروید: SHIK-CHUNK-v2|<nonceB64>|<fileIndex>|<fileName>|<fileSize>|<chunkIndex>|<plainLength>
 */
class ChunkCrypto(
    sessionKey: ByteArray,
    nonce: ByteArray,
    private val fileIndex: Int,
    fileName: String,
    fileSize: Long
) {
    private val keySpec = SecretKeySpec(sessionKey, "AES")
    private val aadPrefix: String
    private val random = SecureRandom()

    init {
        require(sessionKey.size == 32)
        require(nonce.size == 24)
        require(fileIndex >= 0)
        require(fileName.isNotBlank() && fileName.length <= 120)
        require(fileSize >= 0L)
        val encodedNonce = Base64.getEncoder().encodeToString(nonce)
        aadPrefix = "SHIK-CHUNK-v2|$encodedNonce|$fileIndex|$fileName|$fileSize|"
    }

    private fun aad(chunkIndex: Int, plainLength: Int): ByteArray =
        "$aadPrefix$chunkIndex|$plainLength".toByteArray(Charsets.UTF_8)

    /** خروجی: IV (۱۲ بایت) و متن رمز + تگ. */
    fun encrypt(chunkIndex: Int, plain: ByteArray, offset: Int, length: Int): Pair<ByteArray, ByteArray> {
        require(length in 1..MAX_CHUNK_BYTES)
        val iv = ByteArray(IV_BYTES).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad(chunkIndex, length))
        return iv to cipher.doFinal(plain, offset, length)
    }

    fun decrypt(chunkIndex: Int, plainLength: Int, iv: ByteArray, ciphertextAndTag: ByteArray): ByteArray {
        require(plainLength in 1..MAX_CHUNK_BYTES)
        require(iv.size == IV_BYTES)
        require(ciphertextAndTag.size == plainLength + TAG_BYTES)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(aad(chunkIndex, plainLength))
        val plain = cipher.doFinal(ciphertextAndTag)
        require(plain.size == plainLength)
        return plain
    }

    companion object {
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
        const val MAX_CHUNK_BYTES = 524_288
        private const val TAG_BITS = TAG_BYTES * 8
    }
}
