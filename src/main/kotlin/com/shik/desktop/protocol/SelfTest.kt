package com.shik.desktop.protocol

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.LinkedBlockingQueue
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.system.exitProcess

/**
 * تست خودکار پروتکل روی جریان حافظه‌ای (بدون رابط کاربری):
 * پاکت QR ساخته و رمزگشایی می‌شود، میزبان و مهمان دسکتاپ دست‌دهی می‌کنند
 * و هم‌زمان در هر دو جهت فایل می‌فرستند. با `./gradlew protocolSelfTest` اجرا می‌شود.
 */
fun main() {
    val password = "test-password-123"
    val random = SecureRandom()
    val nonce = ByteArray(24).also(random::nextBytes)
    val nonceB64 = Base64.getEncoder().encodeToString(nonce)

    // ۱) پاکت QR مثل حالت میزبان دسکتاپ (ssid و رمز ساختگی + IP واقعی LAN)
    val payload = ShikConnectionPayload(
        ssid = "Shik-Desktop",
        wifiPassword = "dummy-password-1",
        wifiSecurityMode = ShikConnectionPayload.WIFI_SECURITY_WPA2,
        ipAddress = "192.168.1.50",
        port = ShikProtocol.DEFAULT_PORT,
        receiverUsername = "Hesam-PC",
        issuedAtEpochSeconds = System.currentTimeMillis() / 1000,
        nonce = nonceB64,
        receiverAvatarId = "blue",
        lanIpAddress = "192.168.1.50",
        lanPort = ShikProtocol.DEFAULT_PORT,
        routeHint = "LAN"
    )
    val envelope = QrEnvelope.encrypt(payload, password.toCharArray())
    val decoded = QrEnvelope.decrypt(envelope, password.toCharArray())
    check(decoded.nonce == nonceB64 && decoded.lanIpAddress == "192.168.1.50") { "QR roundtrip failed" }
    println("OK  QR envelope roundtrip (${envelope.length} chars)")

    // ۲) فایل‌های آزمایشی دو جهت
    val workDir = File(System.getProperty("java.io.tmpdir"), "shik-selftest-${System.currentTimeMillis()}")
    val hostSave = File(workDir, "host").apply { mkdirs() }
    val clientSave = File(workDir, "client").apply { mkdirs() }
    val fromHost = File(workDir, "from-host.bin").apply {
        writeBytes(ByteArray(1_500_000).also(random::nextBytes))
    }
    val fromClient = File(workDir, "from-client.txt").apply {
        writeText("سلام شیک! ".repeat(5000), Charsets.UTF_8)
    }
    val emptyFile = File(workDir, "empty.dat").apply { writeBytes(ByteArray(0)) }

    val completed = CountDownLatch(3) // دو فایل اصلی + فایل خالی
    val failures = mutableListOf<String>()

    fun listener(tag: String) = object : SessionListener {
        override fun onPeerProfile(name: String, avatarId: String) = println("OK  $tag peer profile: $name")
        override fun onItemUpdated(item: TransferItem) {
            if (item.status == ItemStatus.COMPLETED && item.direction == ItemDirection.INCOMING) {
                println("OK  $tag received ${item.name} (${item.sizeBytes} bytes)")
                completed.countDown()
            }
            if (item.status == ItemStatus.FAILED) synchronized(failures) { failures += "$tag ${item.name}" }
        }
        override fun onStatus(message: String) = println("    $tag: $message")
        override fun onSessionEnded(reason: String) = println("    $tag session ended: $reason")
    }

    // ۳) اتصال حافظه‌ای دوطرفه (همان جریان‌هایی که روی سوکت واقعی هم استفاده می‌شوند)
    val hostToClient = MemoryPipe()
    val clientToHost = MemoryPipe()
    val hostStreams = ShikStreams(
        DataInputStream(clientToHost.input), DataOutputStream(hostToClient.output)
    ) { hostToClient.close(); clientToHost.close() }
    val clientStreams = ShikStreams(
        DataInputStream(hostToClient.input), DataOutputStream(clientToHost.output)
    ) { hostToClient.close(); clientToHost.close() }

    // پروب خالی: طرف مقابل بدون فرستادن چیزی قطع می‌کند؛ نباید به‌عنوان تلاش ناموفق شمرده شود.
    val probePipe = MemoryPipe()
    val probeSink = MemoryPipe()
    val probeStreams = ShikStreams(
        DataInputStream(probePipe.input),
        DataOutputStream(probeSink.output)
    ) { probePipe.close() }
    val probeThread = Thread {
        val result = ShikHandshake.authenticateHost(
            probeStreams, nonce,
            SessionCrypto.deriveSessionKey(password.toCharArray(), nonceB64)
        )
        check(result.wasProbe && result.sessionKey == null) { "probe not ignored" }
        println("OK  empty probe ignored")
    }.apply { isDaemon = true; start() }
    Thread.sleep(200)
    probePipe.close()
    probeThread.join(10_000)
    check(!probeThread.isAlive) { "probe handling hung" }

    // ۴) دست‌دهی دوطرفه و جلسه هم‌زمان
    val hostKey = SessionCrypto.deriveSessionKey(password.toCharArray(), nonceB64)
    lateinit var hostSession: ShikSession
    val hostThread = Thread {
        val result = ShikHandshake.authenticateHost(hostStreams, nonce, hostKey)
        val key = result.sessionKey ?: error("host handshake failed")
        hostSession = ShikSession(hostStreams, key, nonce, isHost = true, "Hesam-PC", hostSave, listener("host"))
        hostSession.enqueueFiles(listOf(fromHost))
        hostSession.run()
    }.apply { isDaemon = true; start() }

    val clientKey = SessionCrypto.deriveSessionKey(password.toCharArray(), nonceB64)
    // سمت مهمان روی جریان حافظه‌ای: همان مراحل connectAsClient بدون سوکت
    val clientHandshake = Thread {
        val input = clientStreams.input
        val output = clientStreams.output
        val magic = ByteArray(ShikProtocol.MAGIC.size)
        input.readFully(magic)
        check(magic.contentEquals(ShikProtocol.MAGIC) && input.readInt() == ShikProtocol.PROTOCOL_VERSION)
        val receiverNonce = ByteArray(ShikProtocol.NONCE_BYTES)
        input.readFully(receiverNonce)
        check(SessionCrypto.constantTimeEquals(nonce, receiverNonce))
        val challenge = ByteArray(SessionCrypto.CHALLENGE_BYTES)
        input.readFully(challenge)
        output.write(ShikProtocol.MAGIC)
        output.writeInt(ShikProtocol.PROTOCOL_VERSION)
        output.write(nonce)
        output.write(SessionCrypto.clientProof(clientKey, nonce, challenge))
        output.flush()
        check(input.readUnsignedByte() == 1) { "host rejected" }
        val serverProof = ByteArray(ShikProtocol.PROOF_BYTES)
        input.readFully(serverProof)
        check(
            SessionCrypto.constantTimeEquals(
                SessionCrypto.serverProof(clientKey, nonce, challenge), serverProof
            )
        )
        println("OK  mutual handshake")
    }.apply { isDaemon = true; start() }
    clientHandshake.join(15_000)
    check(!clientHandshake.isAlive) { "handshake hung" }

    val clientSession = ShikSession(
        clientStreams, clientKey, nonce, isHost = false, "Hesam-Phone", clientSave, listener("client")
    )
    clientSession.enqueueFiles(listOf(fromClient, emptyFile))
    val clientThread = Thread { clientSession.run() }.apply { isDaemon = true; start() }

    val finished = completed.await(60, TimeUnit.SECONDS)
    check(finished) { "transfers did not finish in time" }
    check(failures.isEmpty()) { "failed items: $failures" }

    // ۵) درستی محتوا
    check(File(clientSave, "from-host.bin").readBytes().contentEquals(fromHost.readBytes())) {
        "host->client content mismatch"
    }
    check(File(hostSave, "from-client.txt").readText(Charsets.UTF_8) == fromClient.readText(Charsets.UTF_8)) {
        "client->host content mismatch"
    }
    check(File(hostSave, "empty.dat").exists() && File(hostSave, "empty.dat").length() == 0L) {
        "empty file missing"
    }
    println("OK  full-duplex transfer content verified")

    clientSession.disconnect()
    hostSession.disconnect()
    workDir.deleteRecursively()
    println("ALL TESTS PASSED")
    exitProcess(0)
}

/** لوله حافظه‌ای ساده و امن برای چند نخ، فقط برای تست. */
private class MemoryPipe {
    private val queue = LinkedBlockingQueue<ByteArray>()
    @Volatile private var closed = false

    val output: OutputStream = object : OutputStream() {
        override fun write(b: Int) = write(byteArrayOf(b.toByte()), 0, 1)
        override fun write(b: ByteArray, off: Int, len: Int) {
            if (closed) throw java.io.IOException("Pipe closed")
            if (len > 0) queue.put(b.copyOfRange(off, off + len))
        }
        override fun close() = this@MemoryPipe.close()
    }

    val input: InputStream = object : InputStream() {
        private var current: ByteArray? = null
        private var pos = 0

        override fun read(): Int {
            val one = ByteArray(1)
            val n = read(one, 0, 1)
            return if (n < 0) -1 else one[0].toInt() and 0xFF
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            while (current == null || pos >= current!!.size) {
                val chunk = queue.poll(100, TimeUnit.MILLISECONDS)
                if (chunk == null) {
                    if (closed && queue.isEmpty()) return -1
                    continue
                }
                if (chunk.isEmpty()) return -1 // نشان پایان
                current = chunk
                pos = 0
            }
            val available = current!!.size - pos
            val count = minOf(len, available)
            System.arraycopy(current!!, pos, b, off, count)
            pos += count
            return count
        }

        override fun close() = this@MemoryPipe.close()
    }

    fun close() {
        if (!closed) {
            closed = true
            queue.put(ByteArray(0))
        }
    }
}
