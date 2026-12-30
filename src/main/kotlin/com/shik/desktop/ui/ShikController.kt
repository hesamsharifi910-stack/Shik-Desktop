package com.shik.desktop.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.shik.desktop.protocol.ItemDirection
import com.shik.desktop.protocol.ItemStatus
import com.shik.desktop.protocol.QrEnvelope
import com.shik.desktop.protocol.SessionCrypto
import com.shik.desktop.protocol.SessionListener
import com.shik.desktop.protocol.ShikConnectionPayload
import com.shik.desktop.protocol.ShikHandshake
import com.shik.desktop.protocol.ShikProtocol
import com.shik.desktop.protocol.ShikSession
import com.shik.desktop.protocol.ShikStreams
import com.shik.desktop.protocol.TransferItem
import java.io.File
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.security.SecureRandom
import java.util.Base64

enum class AppMode { HOST, CLIENT }
enum class ConnectionState { IDLE, WAITING, CONNECTING, CONNECTED, EXPIRED, ERROR }

/**
 * مغز رابط کاربری: حالت میزبان (ساخت QR و انتظار) و حالت مهمان (چسباندن QR و اتصال).
 * همه کارهای شبکه روی نخ‌های جدا انجام می‌شود تا رابط کاربری قفل نکند.
 */
class ShikController : SessionListener {
    var mode by mutableStateOf(AppMode.HOST)
    var displayName by mutableStateOf(defaultDeviceName())
    var password by mutableStateOf("")
    var pastedEnvelope by mutableStateOf("")
    var saveDir by mutableStateOf(defaultSaveDir())
    var state by mutableStateOf(ConnectionState.IDLE)
    var statusMessage by mutableStateOf("برای شروع، رمز اتصال را وارد کن و QR بساز.")
    var peerName by mutableStateOf<String?>(null)
    var qrEnvelope by mutableStateOf<String?>(null)
    var qrSecondsLeft by mutableStateOf(0)
    var lanAddress by mutableStateOf<String?>(null)

    val items = mutableStateListOf<TransferItem>()
    val pendingFiles = mutableStateListOf<File>()

    @Volatile private var session: ShikSession? = null
    @Volatile private var listenerSocket: ServerSocket? = null
    @Volatile private var hostingGeneration = 0

    val isConnected: Boolean get() = state == ConnectionState.CONNECTED

    // ---------- حالت میزبان ----------

    fun startHosting() {
        if (password.length < 8) {
            statusMessage = "رمز اتصال باید حداقل ۸ نویسه باشد."
            state = ConnectionState.ERROR
            return
        }
        val lanIp = findLanIpv4()
        if (lanIp == null) {
            statusMessage = "آی‌پی شبکه محلی پیدا نشد؛ مطمئن شو لپ‌تاپ به وای‌فای وصل است."
            state = ConnectionState.ERROR
            return
        }
        stopNetworking()
        val generation = ++hostingGeneration
        state = ConnectionState.WAITING
        statusMessage = "در حال ساخت QR…"
        Thread {
            try {
                val random = SecureRandom()
                val nonce = ByteArray(24).also(random::nextBytes)
                val nonceB64 = Base64.getEncoder().encodeToString(nonce)
                val server = ShikHandshake.openListener(ShikProtocol.DEFAULT_PORT)
                listenerSocket = server
                val port = server.localPort
                // اندروید ssid و رمز وای‌فای معتبر می‌خواهد؛ روی LAN این‌ها ساختگی‌اند
                // و گوشی از مسیر lanIpAddress/lanPort وصل می‌شود.
                val payload = ShikConnectionPayload(
                    ssid = "Shik-Desktop",
                    wifiPassword = randomAsciiPassword(random),
                    wifiSecurityMode = ShikConnectionPayload.WIFI_SECURITY_WPA2,
                    ipAddress = lanIp,
                    port = port,
                    receiverUsername = displayName.ifBlank { "Shik" }.take(64),
                    issuedAtEpochSeconds = System.currentTimeMillis() / 1000,
                    nonce = nonceB64,
                    receiverAvatarId = "blue",
                    lanIpAddress = lanIp,
                    lanPort = port,
                    routeHint = "LAN"
                )
                val envelope = QrEnvelope.encrypt(payload, password.toCharArray())
                val sessionKey = SessionCrypto.deriveSessionKey(password.toCharArray(), nonceB64)
                val expiresAt = System.currentTimeMillis() + 180_000L
                qrEnvelope = envelope
                lanAddress = "$lanIp:$port"
                statusMessage = "QR را با گوشی اسکن کن یا متن آن را برای لپ‌تاپ دیگر بفرست."
                startCountdown(generation, expiresAt)

                var failures = 0
                var authenticated = false
                while (generation == hostingGeneration &&
                    System.currentTimeMillis() < expiresAt && failures < 5 && !authenticated
                ) {
                    server.soTimeout =
                        (expiresAt - System.currentTimeMillis()).coerceIn(1L, 181_000L).toInt()
                    val socket = try {
                        server.accept()
                    } catch (_: Exception) {
                        break
                    }
                    socket.soTimeout = ShikProtocol.HANDSHAKE_TIMEOUT_MS
                    val streams = ShikStreams.fromSocket(socket)
                    val result = runCatching {
                        ShikHandshake.authenticateHost(streams, nonce, sessionKey)
                    }.getOrNull()
                    val key = result?.sessionKey
                    if (key == null) {
                        // پروب خالی گوشی تلاش ناموفق حساب نمی‌شود.
                        if (result?.wasProbe != true) failures++
                        runCatching { socket.close() }
                    } else {
                        authenticated = true
                        runCatching { server.close() }
                        listenerSocket = null
                        socket.soTimeout = ShikProtocol.SOCKET_READ_TIMEOUT_MS
                        state = ConnectionState.CONNECTED
                        val newSession = ShikSession(
                            streams, key, nonce, isHost = true,
                            localName = displayName.ifBlank { "Shik" },
                            saveDir = saveDir, listener = this
                        )
                        session = newSession
                        flushPendingFiles(newSession)
                        newSession.run() // تا پایان جلسه روی همین نخ می‌ماند
                    }
                }
                if (!authenticated && generation == hostingGeneration &&
                    state == ConnectionState.WAITING
                ) {
                    state = ConnectionState.EXPIRED
                    statusMessage = "QR منقضی شد؛ یک QR تازه بساز."
                    qrEnvelope = null
                    qrSecondsLeft = 0
                }
                sessionKey.fill(0)
                runCatching { server.close() }
            } catch (e: Exception) {
                if (generation == hostingGeneration && state == ConnectionState.WAITING) {
                    state = ConnectionState.ERROR
                    statusMessage = "خطا در حالت میزبان: ${e.message ?: e.javaClass.simpleName}"
                }
            }
        }.apply { isDaemon = true; name = "Shik-Host"; start() }
    }

    private fun startCountdown(generation: Int, expiresAt: Long) {
        Thread {
            while (generation == hostingGeneration && state == ConnectionState.WAITING) {
                val left = ((expiresAt - System.currentTimeMillis()) / 1000).toInt()
                qrSecondsLeft = left.coerceAtLeast(0)
                if (left <= 0) break
                Thread.sleep(500)
            }
        }.apply { isDaemon = true; name = "Shik-QrCountdown"; start() }
    }

    // ---------- حالت مهمان ----------

    fun connectAsClient() {
        if (password.length < 8) {
            statusMessage = "رمز اتصال میزبان را وارد کن (حداقل ۸ نویسه)."
            state = ConnectionState.ERROR
            return
        }
        if (pastedEnvelope.isBlank()) {
            statusMessage = "متن QR میزبان را اینجا بچسبان."
            state = ConnectionState.ERROR
            return
        }
        stopNetworking()
        val generation = ++hostingGeneration
        state = ConnectionState.CONNECTING
        statusMessage = "در حال اتصال…"
        Thread {
            try {
                val payload = QrEnvelope.decrypt(pastedEnvelope, password.toCharArray())
                val nonce = Base64.getDecoder().decode(payload.nonce)
                val sessionKey = SessionCrypto.deriveSessionKey(password.toCharArray(), payload.nonce)
                // اول مسیر LAN، بعد آدرس اصلی (مثلاً هات‌اسپات گوشی که دستی به آن وصل شده‌ای).
                val targets = mutableListOf<Pair<String, Int>>()
                if (!payload.lanIpAddress.isNullOrBlank()) {
                    targets += payload.lanIpAddress to
                        (if (payload.lanPort in 1..65535) payload.lanPort else payload.port)
                }
                targets += payload.ipAddress to payload.port
                var socket: ShikStreams? = null
                var lastError: Exception? = null
                for ((host, port) in targets.distinct()) {
                    try {
                        socket = ShikHandshake.connectAsClient(host, port, nonce, sessionKey)
                        break
                    } catch (e: Exception) {
                        lastError = e
                    }
                }
                val connectedStreams = socket ?: throw (lastError ?: Exception("اتصال ناموفق بود."))
                if (generation != hostingGeneration) {
                    connectedStreams.close()
                    return@Thread
                }
                state = ConnectionState.CONNECTED
                val newSession = ShikSession(
                    connectedStreams, sessionKey, nonce, isHost = false,
                    localName = displayName.ifBlank { "Shik" },
                    saveDir = saveDir, listener = this
                )
                session = newSession
                flushPendingFiles(newSession)
                newSession.run()
            } catch (e: Exception) {
                if (generation == hostingGeneration) {
                    state = ConnectionState.ERROR
                    statusMessage = when {
                        e.message?.contains("منقضی") == true ->
                            "QR منقضی شده؛ از میزبان QR تازه بگیر."
                        e is javax.crypto.AEADBadTagException ->
                            "رمز اتصال اشتباه است یا متن QR کامل نیست."
                        else -> "اتصال ناموفق بود: ${e.message ?: e.javaClass.simpleName}"
                    }
                }
            }
        }.apply { isDaemon = true; name = "Shik-Client"; start() }
    }

    // ---------- مشترک ----------

    fun addFiles(files: List<File>) {
        val valid = files.filter { it.isFile }
        if (valid.isEmpty()) return
        val active = session
        if (isConnected && active != null) {
            active.enqueueFiles(valid)
        } else {
            pendingFiles.addAll(valid)
            statusMessage = "${pendingFiles.size} فایل آماده ارسال است؛ به محض اتصال فرستاده می‌شود."
        }
    }

    fun removePending(file: File) {
        pendingFiles.remove(file)
    }

    fun cancelItem(item: TransferItem) {
        session?.cancelItem(item.id)
    }

    fun disconnect() {
        hostingGeneration++
        stopNetworking()
        state = ConnectionState.IDLE
        peerName = null
        qrEnvelope = null
        qrSecondsLeft = 0
        statusMessage = "اتصال بسته شد."
    }

    private fun stopNetworking() {
        runCatching { listenerSocket?.close() }
        listenerSocket = null
        session?.disconnect()
        session = null
    }

    private fun flushPendingFiles(active: ShikSession) {
        if (pendingFiles.isNotEmpty()) {
            val files = pendingFiles.toList()
            pendingFiles.clear()
            active.enqueueFiles(files)
        }
    }

    // ---------- SessionListener ----------

    override fun onPeerProfile(name: String, avatarId: String) {
        peerName = name
    }

    override fun onItemUpdated(item: TransferItem) {
        val index = items.indexOfFirst { it.id == item.id }
        if (index >= 0) items[index] = item else items.add(0, item)
    }

    override fun onStatus(message: String) {
        statusMessage = message
    }

    override fun onSessionEnded(reason: String) {
        session = null
        if (state == ConnectionState.CONNECTED) {
            state = ConnectionState.IDLE
            peerName = null
            qrEnvelope = null
            statusMessage = reason
        }
    }

    companion object {
        fun defaultSaveDir(): File {
            val home = File(System.getProperty("user.home"))
            val downloads = File(home, "Downloads")
            return File(if (downloads.isDirectory) downloads else home, "Shik")
        }

        fun defaultDeviceName(): String {
            val env = System.getenv("COMPUTERNAME") ?: System.getenv("HOSTNAME")
            return env?.takeIf { it.isNotBlank() } ?: "Shik Desktop"
        }

        /** آی‌پی خصوصی شبکه محلی؛ ترجیح با 192.168 و بعد 10 و 172.16 تا 31. */
        fun findLanIpv4(): String? {
            val candidates = mutableListOf<String>()
            val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
            for (iface in interfaces) {
                if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                for (address in iface.inetAddresses) {
                    if (address is Inet4Address && address.isSiteLocalAddress) {
                        candidates += address.hostAddress
                    }
                }
            }
            return candidates.firstOrNull { it.startsWith("192.168.") }
                ?: candidates.firstOrNull { it.startsWith("10.") }
                ?: candidates.firstOrNull()
        }

        private fun randomAsciiPassword(random: SecureRandom): String {
            val chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
            return (1..16).map { chars[random.nextInt(chars.length)] }.joinToString("")
        }
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "$bytes B"
    val units = listOf("KB", "MB", "GB", "TB")
    var value = bytes.toDouble()
    var unit = -1
    while (value >= 1024 && unit < units.lastIndex) {
        value /= 1024
        unit++
    }
    return String.format("%.1f %s", value, units[unit])
}

fun formatSpeed(bytesPerSecond: Long): String =
    if (bytesPerSecond <= 0) "" else formatBytes(bytesPerSecond) + "/s"

fun itemStatusText(item: TransferItem): String = when (item.status) {
    ItemStatus.QUEUED -> "در صف"
    ItemStatus.TRANSFERRING -> {
        val percent = if (item.sizeBytes > 0) {
            (item.transferredBytes * 100 / item.sizeBytes).toInt()
        } else 100
        val direction = if (item.direction == ItemDirection.OUTGOING) "در حال ارسال" else "در حال دریافت"
        "$direction • $percent٪"
    }
    ItemStatus.COMPLETED -> "کامل شد ✓"
    ItemStatus.CANCELLED -> "لغو شد"
    ItemStatus.FAILED -> "ناموفق"
}
