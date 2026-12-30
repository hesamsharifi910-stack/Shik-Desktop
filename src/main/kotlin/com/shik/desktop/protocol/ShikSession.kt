package com.shik.desktop.protocol

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.IOException
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * جلسه انتقال دوطرفه شیک (پروتکل v5 - SHIKXFR5)، هم‌قالب SocketTransferEngine اندروید.
 * بعد از دست‌دهی، هر دو طرف هم‌زمان می‌توانند فایل بفرستند و بگیرند.
 */

enum class ItemDirection { OUTGOING, INCOMING }
enum class ItemStatus { QUEUED, TRANSFERRING, COMPLETED, CANCELLED, FAILED }

data class TransferItem(
    val id: String,
    val name: String,
    val sizeBytes: Long,
    val direction: ItemDirection,
    val transferredBytes: Long = 0L,
    val status: ItemStatus = ItemStatus.QUEUED,
    val speedBytesPerSecond: Long = 0L,
    val savedPath: String? = null
)

interface SessionListener {
    fun onPeerProfile(name: String, avatarId: String)
    fun onItemUpdated(item: TransferItem)
    fun onStatus(message: String)
    fun onSessionEnded(reason: String)
}

/**
 * جریان‌های ورودی/خروجی یک اتصال. یک بار ساخته می‌شوند تا بافر دست‌دهی و جلسه یکی باشد
 * و هیچ بایتی بین دست‌دهی و شروع جلسه گم نشود.
 */
class ShikStreams(
    val input: DataInputStream,
    val output: DataOutputStream,
    private val closeAction: () -> Unit
) {
    fun close() = runCatching { closeAction() }

    companion object {
        fun fromSocket(socket: Socket): ShikStreams = ShikStreams(
            DataInputStream(BufferedInputStream(socket.getInputStream(), 256 * 1024)),
            DataOutputStream(BufferedOutputStream(socket.getOutputStream(), 256 * 1024))
        ) { runCatching { socket.close() } }
    }
}

object ShikProtocol {
    const val DEFAULT_PORT = 45872
    const val PROTOCOL_VERSION = 5
    const val NONCE_BYTES = 24
    const val PROOF_BYTES = 32
    const val END_MARKER = 0x5348494B // "SHIK"
    val MAGIC: ByteArray = "SHIKXFR5".toByteArray(Charsets.US_ASCII)

    const val FRAME_ITEM_START = 1
    const val FRAME_ITEM_CHUNK = 2
    const val FRAME_ITEM_EOF = 3
    const val FRAME_ITEM_ABORT = 4
    const val FRAME_KEEPALIVE = 6
    const val FRAME_ITEM_READY = 7
    const val FRAME_ITEM_DONE_ACK = 8
    const val FRAME_DISCONNECT = 9
    const val FRAME_ITEM_CANCEL_REQUEST = 10

    const val MAX_ITEM_BYTES = 8L * 1024 * 1024 * 1024
    const val MAX_TOTAL_BYTES = 32L * 1024 * 1024 * 1024
    const val MAX_ITEM_HEADER_BYTES = 8 * 1024
    const val MAX_PROFILE_FRAME_BYTES = 96 * 1024
    const val HANDSHAKE_TIMEOUT_MS = 8_000
    const val SOCKET_READ_TIMEOUT_MS = 35_000
    const val KEEPALIVE_INTERVAL_MS = 10_000L
    const val ACK_TIMEOUT_SECONDS = 30L
    const val SEND_CHUNK_BYTES = ChunkCrypto.MAX_CHUNK_BYTES // دسکتاپ همیشه ۵۱۲KB می‌فرستد

    val ALLOWED_WIRE_TYPES = setOf("APK", "APK_BUNDLE", "MEDIA", "FILE", "CONTACT_VCF", "CONTACT_JSON")

    fun sanitizeName(name: String): String {
        val cleaned = name.replace(Regex("[\\\\/:*?\"<>|\\u0000-\\u001F]"), "_").trim().take(120)
        return cleaned.ifBlank { "file" }.let { if (it == "." || it == "..") "file" else it }
    }

    fun wireTypeFor(file: File): String {
        val ext = file.extension.lowercase()
        return when (ext) {
            "apk" -> "APK"
            "jpg", "jpeg", "png", "gif", "webp", "bmp", "heic",
            "mp4", "mkv", "mov", "avi", "webm",
            "mp3", "wav", "ogg", "m4a", "flac", "aac" -> "MEDIA"
            "vcf" -> "CONTACT_VCF"
            else -> "FILE"
        }
    }

    fun mimeTypeFor(file: File): String = when (file.extension.lowercase()) {
        "jpg", "jpeg" -> "image/jpeg"
        "png" -> "image/png"
        "gif" -> "image/gif"
        "webp" -> "image/webp"
        "mp4" -> "video/mp4"
        "mkv" -> "video/x-matroska"
        "mov" -> "video/quicktime"
        "mp3" -> "audio/mpeg"
        "wav" -> "audio/wav"
        "ogg" -> "audio/ogg"
        "pdf" -> "application/pdf"
        "apk" -> "application/vnd.android.package-archive"
        "vcf" -> "text/vcard"
        "txt" -> "text/plain"
        "zip" -> "application/zip"
        else -> "application/octet-stream"
    }
}

/** فریم JSON رمزنگاری‌شده: IV دوازده‌بایتی + طول + متن رمز. مثل اندروید. */
internal object EncryptedJsonFrame {
    private val random = SecureRandom()

    fun write(output: DataOutputStream, sessionKey: ByteArray, aad: ByteArray, json: JSONObject) {
        val plain = json.toString().toByteArray(Charsets.UTF_8)
        val iv = ByteArray(12).also(random::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        val encrypted = cipher.doFinal(plain)
        plain.fill(0)
        output.write(iv)
        output.writeInt(encrypted.size)
        output.write(encrypted)
    }

    fun read(input: DataInputStream, sessionKey: ByteArray, aad: ByteArray, maxPlainBytes: Int): JSONObject {
        val iv = ByteArray(12)
        input.readFully(iv)
        val encryptedLength = input.readInt()
        require(encryptedLength in 17..(maxPlainBytes + 16)) { "Encrypted control frame size is invalid." }
        val encrypted = ByteArray(encryptedLength)
        input.readFully(encrypted)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(sessionKey, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(aad)
        val plain = cipher.doFinal(encrypted)
        require(plain.size in 1..maxPlainBytes) { "Decrypted control frame exceeds limit." }
        val json = JSONObject(String(plain, Charsets.UTF_8))
        plain.fill(0)
        return json
    }

    fun profileAad(nonce: ByteArray, side: String): ByteArray =
        "SHIK-PROFILE-v5|${Base64.getEncoder().encodeToString(nonce)}|$side".toByteArray(Charsets.UTF_8)

    fun itemAad(nonce: ByteArray, wireSeq: Int): ByteArray =
        "SHIK-ITEM-v5|${Base64.getEncoder().encodeToString(nonce)}|$wireSeq".toByteArray(Charsets.UTF_8)
}

private class OutgoingEntry(val item: TransferItem, val file: File) {
    val cancelRequested = AtomicBoolean(false)
    @Volatile var wireSeq: Int = -1
}

private class IncomingState(
    val item: TransferItem,
    val wireSeq: Int,
    val partFile: File,
    val finalFile: File,
    val crypto: ChunkCrypto
) {
    val output = BufferedOutputStream(partFile.outputStream(), 256 * 1024)
    var written: Long = 0L
    var chunkIndex: Int = 0
    var lastProgressNanos: Long = 0L
    var windowStartNanos: Long = System.nanoTime()
    var windowBytes: Long = 0L
    var speed: Long = 0L
}

/**
 * یک جلسه متصل. سازنده را با سوکتِ دست‌دهی‌شده صدا بزنید و [run] را روی یک نخ جدا اجرا کنید؛
 * حلقه دریافت روی همان نخ می‌چرخد و ارسال روی نخ خودش.
 */
class ShikSession(
    private val streams: ShikStreams,
    private val sessionKey: ByteArray,
    private val nonce: ByteArray,
    private val isHost: Boolean,
    private val localName: String,
    private val saveDir: File,
    private val listener: SessionListener
) {
    private val outputLock = Any()
    private val ended = AtomicBoolean(false)
    private val outgoingQueue = LinkedBlockingQueue<OutgoingEntry>()
    private val outgoingById = ConcurrentHashMap<String, OutgoingEntry>()
    private val incomingBySeq = ConcurrentHashMap<Int, IncomingState>()
    private val incomingAbortedSeqs = ConcurrentHashMap.newKeySet<Int>()
    private val pendingReady = ConcurrentHashMap<Int, CompletableFuture<Boolean>>()
    private val pendingDone = ConcurrentHashMap<Int, CompletableFuture<Boolean>>()
    @Volatile private var output: DataOutputStream? = null
    private var cumulativeIncomingBytes = 0L

    fun enqueueFiles(files: List<File>) {
        for (file in files) {
            if (!file.isFile) continue
            val item = TransferItem(
                id = "out_" + UUID.randomUUID().toString().take(12),
                name = ShikProtocol.sanitizeName(file.name),
                sizeBytes = file.length(),
                direction = ItemDirection.OUTGOING
            )
            val entry = OutgoingEntry(item, file)
            outgoingById[item.id] = entry
            outgoingQueue.offer(entry)
            listener.onItemUpdated(item)
        }
    }

    fun cancelItem(itemId: String) {
        val outgoing = outgoingById[itemId]
        if (outgoing != null) {
            outgoing.cancelRequested.set(true)
            if (outgoing.wireSeq < 0) {
                outgoingQueue.remove(outgoing)
                listener.onItemUpdated(outgoing.item.copy(status = ItemStatus.CANCELLED))
            }
            return
        }
        // آیتم ورودی: از فرستنده بخواه لغو کند و فایل ناقص را پاک کن.
        val incoming = incomingBySeq.values.firstOrNull { it.item.id == itemId } ?: return
        incomingAbortedSeqs.add(incoming.wireSeq)
        incomingBySeq.remove(incoming.wireSeq)
        runCatching { incoming.output.close() }
        runCatching { incoming.partFile.delete() }
        listener.onItemUpdated(incoming.item.copy(status = ItemStatus.CANCELLED, transferredBytes = incoming.written))
        sendControlFrame(ShikProtocol.FRAME_ITEM_CANCEL_REQUEST, incoming.wireSeq)
    }

    fun disconnect() {
        if (ended.compareAndSet(false, true)) {
            runCatching {
                synchronized(outputLock) {
                    output?.let {
                        it.writeByte(ShikProtocol.FRAME_DISCONNECT)
                        it.writeInt(ShikProtocol.END_MARKER)
                        it.flush()
                    }
                }
            }
        }
        streams.close()
    }

    private fun sendControlFrame(type: Int, wireSeq: Int, extraByte: Int? = null) {
        runCatching {
            synchronized(outputLock) {
                output?.let {
                    it.writeByte(type)
                    it.writeInt(wireSeq)
                    if (extraByte != null) it.writeByte(extraByte)
                    it.flush()
                }
            }
        }
    }

    fun run() {
        val input = streams.input
        val out = streams.output
        output = out
        var endReason = "اتصال بسته شد."
        try {
            // تبادل پروفایل رمزنگاری‌شده؛ مهمان اول می‌فرستد، میزبان بعدش.
            val localProfile = JSONObject().apply {
                put("name", localName.replace(Regex("[\\\\/:*?\"<>|\\u0000-\\u001F]"), "_").trim().take(64).ifBlank { "Shik" })
                put("avatarId", "blue")
            }
            val peerProfile: JSONObject = if (isHost) {
                val client = EncryptedJsonFrame.read(
                    input, sessionKey, EncryptedJsonFrame.profileAad(nonce, "CLIENT"),
                    ShikProtocol.MAX_PROFILE_FRAME_BYTES
                )
                synchronized(outputLock) {
                    EncryptedJsonFrame.write(out, sessionKey, EncryptedJsonFrame.profileAad(nonce, "HOST"), localProfile)
                    out.flush()
                }
                client
            } else {
                synchronized(outputLock) {
                    EncryptedJsonFrame.write(out, sessionKey, EncryptedJsonFrame.profileAad(nonce, "CLIENT"), localProfile)
                    out.flush()
                }
                EncryptedJsonFrame.read(
                    input, sessionKey, EncryptedJsonFrame.profileAad(nonce, "HOST"),
                    ShikProtocol.MAX_PROFILE_FRAME_BYTES
                )
            }
            val peerName = peerProfile.optString("name", "Shik").ifBlank { "Shik" }
            listener.onPeerProfile(peerName, peerProfile.optString("avatarId", "blue"))
            listener.onStatus("متصل شد به $peerName")

            val keepAlive = Thread {
                while (!ended.get()) {
                    try {
                        Thread.sleep(ShikProtocol.KEEPALIVE_INTERVAL_MS)
                    } catch (_: InterruptedException) {
                        break
                    }
                    if (ended.get()) break
                    runCatching {
                        synchronized(outputLock) {
                            out.writeByte(ShikProtocol.FRAME_KEEPALIVE)
                            out.flush()
                        }
                    }
                }
            }.apply { isDaemon = true; name = "Shik-KeepAlive"; start() }

            val sender = Thread { senderLoop(out) }
                .apply { isDaemon = true; name = "Shik-SendLoop"; start() }

            try {
                receiverLoop(input, out)
            } finally {
                ended.set(true)
                keepAlive.interrupt()
                sender.interrupt()
                pendingReady.values.forEach { it.complete(false) }
                pendingDone.values.forEach { it.complete(false) }
            }
        } catch (e: EOFException) {
            endReason = "طرف مقابل اتصال را بست."
        } catch (e: Exception) {
            if (!ended.get()) endReason = "اتصال قطع شد: ${e.message ?: e.javaClass.simpleName}"
        } finally {
            ended.set(true)
            // فایل‌های ناقص ورودی پاک می‌شوند.
            incomingBySeq.values.forEach { state ->
                runCatching { state.output.close() }
                runCatching { state.partFile.delete() }
            }
            incomingBySeq.clear()
            streams.close()
            sessionKey.fill(0)
            listener.onSessionEnded(endReason)
        }
    }

    private fun senderLoop(out: DataOutputStream) {
        var localSeq = 0
        val plainBuffer = ByteArray(ShikProtocol.SEND_CHUNK_BYTES)
        try {
            while (!ended.get()) {
                val entry = try {
                    outgoingQueue.poll(500, TimeUnit.MILLISECONDS)
                } catch (_: InterruptedException) {
                    break
                } ?: continue
                if (entry.cancelRequested.get()) {
                    listener.onItemUpdated(entry.item.copy(status = ItemStatus.CANCELLED))
                    continue
                }
                val wireSeq = (localSeq shl 1) or (if (isHost) 0 else 1)
                localSeq++
                entry.wireSeq = wireSeq
                val file = entry.file
                val name = entry.item.name
                val size = file.length()
                if (size > ShikProtocol.MAX_ITEM_BYTES) {
                    listener.onItemUpdated(entry.item.copy(status = ItemStatus.FAILED))
                    listener.onStatus("فایل $name از سقف ۸ گیگابایت شیک بزرگ‌تر است.")
                    continue
                }
                val itemJson = JSONObject().apply {
                    put("index", wireSeq)
                    put("id", entry.item.id)
                    put("name", name)
                    put("mimeType", ShikProtocol.mimeTypeFor(file))
                    put("wireType", ShikProtocol.wireTypeFor(file))
                    put("sizeBytes", size)
                }
                val readyFuture = CompletableFuture<Boolean>()
                val doneFuture = CompletableFuture<Boolean>()
                pendingReady[wireSeq] = readyFuture
                pendingDone[wireSeq] = doneFuture
                synchronized(outputLock) {
                    out.writeByte(ShikProtocol.FRAME_ITEM_START)
                    out.writeInt(wireSeq)
                    EncryptedJsonFrame.write(out, sessionKey, EncryptedJsonFrame.itemAad(nonce, wireSeq), itemJson)
                    out.flush()
                }
                val accepted = readyFuture.get(ShikProtocol.ACK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                if (!accepted) {
                    pendingDone.remove(wireSeq)
                    listener.onItemUpdated(entry.item.copy(status = ItemStatus.FAILED))
                    listener.onStatus("طرف مقابل $name را رد کرد.")
                    continue
                }
                listener.onItemUpdated(entry.item.copy(status = ItemStatus.TRANSFERRING))
                val crypto = ChunkCrypto(sessionKey, nonce, wireSeq, name, size)
                var sent = 0L
                var chunkIndex = 0
                var aborted = false
                var windowStart = System.nanoTime()
                var windowBytes = 0L
                var speed = 0L
                var lastProgress = 0L
                BufferedInputStream(file.inputStream(), 256 * 1024).use { stream ->
                    while (!ended.get()) {
                        if (entry.cancelRequested.get()) {
                            aborted = true
                            break
                        }
                        val count = stream.read(plainBuffer, 0, plainBuffer.size)
                        if (count < 0) break
                        if (count == 0) continue
                        val (iv, ciphertext) = crypto.encrypt(chunkIndex, plainBuffer, 0, count)
                        synchronized(outputLock) {
                            out.writeByte(ShikProtocol.FRAME_ITEM_CHUNK)
                            out.writeInt(wireSeq)
                            out.writeInt(count)
                            out.write(iv)
                            out.writeInt(ciphertext.size)
                            out.write(ciphertext)
                            if ((chunkIndex and 3) == 3) out.flush()
                        }
                        chunkIndex++
                        sent += count
                        windowBytes += count
                        val now = System.nanoTime()
                        if (now - windowStart >= 250_000_000L) {
                            speed = (windowBytes * 1_000_000_000.0 / (now - windowStart)).toLong()
                            windowStart = now
                            windowBytes = 0L
                        }
                        if (now - lastProgress >= 120_000_000L || sent >= size) {
                            lastProgress = now
                            listener.onItemUpdated(
                                entry.item.copy(
                                    status = ItemStatus.TRANSFERRING,
                                    transferredBytes = sent,
                                    speedBytesPerSecond = speed
                                )
                            )
                        }
                    }
                }
                if (ended.get()) break
                if (aborted) {
                    sendControlFrame(ShikProtocol.FRAME_ITEM_ABORT, wireSeq)
                    runCatching { doneFuture.get(ShikProtocol.ACK_TIMEOUT_SECONDS, TimeUnit.SECONDS) }
                    listener.onItemUpdated(
                        entry.item.copy(status = ItemStatus.CANCELLED, transferredBytes = sent)
                    )
                } else {
                    sendControlFrame(ShikProtocol.FRAME_ITEM_EOF, wireSeq)
                    val savedOk = runCatching {
                        doneFuture.get(ShikProtocol.ACK_TIMEOUT_SECONDS, TimeUnit.SECONDS)
                    }.getOrDefault(false)
                    listener.onItemUpdated(
                        entry.item.copy(
                            status = if (savedOk) ItemStatus.COMPLETED else ItemStatus.FAILED,
                            transferredBytes = sent,
                            speedBytesPerSecond = 0L
                        )
                    )
                    if (!savedOk) listener.onStatus("ذخیره $name در طرف مقابل انجام نشد.")
                }
            }
        } catch (e: Exception) {
            if (!ended.get()) {
                listener.onStatus("خطای ارسال: ${e.message ?: e.javaClass.simpleName}")
                disconnect()
            }
        } finally {
            plainBuffer.fill(0)
        }
    }

    private fun receiverLoop(input: DataInputStream, out: DataOutputStream) {
        val expectedPeerParity = if (isHost) 1 else 0
        val ivBuffer = ByteArray(ChunkCrypto.IV_BYTES)
        while (!ended.get()) {
            val frameType = try {
                input.readUnsignedByte()
            } catch (_: EOFException) {
                break
            } catch (e: IOException) {
                if (!ended.get()) break else throw e
            }
            when (frameType) {
                ShikProtocol.FRAME_KEEPALIVE -> Unit
                ShikProtocol.FRAME_DISCONNECT -> {
                    require(input.readInt() == ShikProtocol.END_MARKER) { "Malformed disconnect marker." }
                    break
                }
                ShikProtocol.FRAME_ITEM_CANCEL_REQUEST -> {
                    val wireSeq = input.readInt()
                    outgoingById.values.firstOrNull { it.wireSeq == wireSeq }
                        ?.cancelRequested?.set(true)
                }
                ShikProtocol.FRAME_ITEM_READY -> {
                    val wireSeq = input.readInt()
                    val accepted = input.readUnsignedByte() == 1
                    pendingReady.remove(wireSeq)?.complete(accepted)
                }
                ShikProtocol.FRAME_ITEM_DONE_ACK -> {
                    val wireSeq = input.readInt()
                    val ok = input.readUnsignedByte() == 1
                    pendingDone.remove(wireSeq)?.complete(ok)
                }
                ShikProtocol.FRAME_ITEM_START -> {
                    val wireSeq = input.readInt()
                    require(wireSeq >= 0 && (wireSeq and 1) == expectedPeerParity) {
                        "Peer sent an invalid item sequence parity."
                    }
                    require(!incomingBySeq.containsKey(wireSeq)) { "Duplicate active transfer stream $wireSeq." }
                    val itemJson = EncryptedJsonFrame.read(
                        input, sessionKey, EncryptedJsonFrame.itemAad(nonce, wireSeq),
                        ShikProtocol.MAX_ITEM_HEADER_BYTES
                    )
                    require(itemJson.getInt("index") == wireSeq) { "Transfer item sequence mismatch." }
                    val itemId = "in_${wireSeq}_" + itemJson.optString("id").take(48).ifBlank { "item" }
                    val rawName = itemJson.getString("name")
                    val name = ShikProtocol.sanitizeName(rawName)
                    val wireType = itemJson.getString("wireType")
                    require(wireType in ShikProtocol.ALLOWED_WIRE_TYPES) { "Unsupported transfer item type." }
                    val announcedSize = itemJson.getLong("sizeBytes")
                    require(announcedSize in 0..ShikProtocol.MAX_ITEM_BYTES) { "File size exceeds Shik's transfer limit." }
                    cumulativeIncomingBytes += announcedSize
                    require(cumulativeIncomingBytes <= ShikProtocol.MAX_TOTAL_BYTES) {
                        "Transfer exceeds Shik's 32 GB session limit."
                    }
                    saveDir.mkdirs()
                    val finalFile = uniqueFile(saveDir, name)
                    val partFile = File(saveDir, finalFile.name + ".part")
                    // AAD تکه‌ها با نامِ فرستاده‌شده ساخته می‌شود؛ اگر نام خام معتبر بود همان را نگه دار.
                    val cryptoName = if (rawName.isNotBlank() && rawName.length <= 120) rawName else name
                    val state = IncomingState(
                        item = TransferItem(
                            id = itemId,
                            name = name,
                            sizeBytes = announcedSize,
                            direction = ItemDirection.INCOMING,
                            status = ItemStatus.TRANSFERRING
                        ),
                        wireSeq = wireSeq,
                        partFile = partFile,
                        finalFile = finalFile,
                        crypto = ChunkCrypto(sessionKey, nonce, wireSeq, cryptoName, announcedSize)
                    )
                    incomingBySeq[wireSeq] = state
                    listener.onItemUpdated(state.item)
                    sendControlFrame(ShikProtocol.FRAME_ITEM_READY, wireSeq, 1)
                }
                ShikProtocol.FRAME_ITEM_CHUNK -> {
                    val wireSeq = input.readInt()
                    val state = incomingBySeq[wireSeq]
                    if (state == null && wireSeq in incomingAbortedSeqs) {
                        // تکه‌های فایل لغوشده را فقط رد کن تا جریان هماهنگ بماند.
                        val plainCount = input.readInt()
                        require(plainCount in 1..ChunkCrypto.MAX_CHUNK_BYTES)
                        input.readFully(ivBuffer)
                        val encryptedLength = input.readInt()
                        require(encryptedLength == plainCount + ChunkCrypto.TAG_BYTES)
                        skipFully(input, encryptedLength)
                        continue
                    }
                    val active = state ?: throw IOException("Received chunk for unknown item $wireSeq.")
                    val plainCount = input.readInt()
                    require(plainCount in 1..ChunkCrypto.MAX_CHUNK_BYTES &&
                        active.written + plainCount <= active.item.sizeBytes) { "Invalid encrypted chunk size." }
                    input.readFully(ivBuffer)
                    val encryptedLength = input.readInt()
                    require(encryptedLength == plainCount + ChunkCrypto.TAG_BYTES) {
                        "Encrypted chunk length is invalid."
                    }
                    val ciphertext = ByteArray(encryptedLength)
                    input.readFully(ciphertext)
                    val plain = active.crypto.decrypt(active.chunkIndex, plainCount, ivBuffer.copyOf(), ciphertext)
                    active.output.write(plain)
                    active.written += plain.size
                    active.chunkIndex++
                    active.windowBytes += plain.size
                    val now = System.nanoTime()
                    if (now - active.windowStartNanos >= 250_000_000L) {
                        active.speed =
                            (active.windowBytes * 1_000_000_000.0 / (now - active.windowStartNanos)).toLong()
                        active.windowStartNanos = now
                        active.windowBytes = 0L
                    }
                    if (now - active.lastProgressNanos >= 120_000_000L || active.written >= active.item.sizeBytes) {
                        active.lastProgressNanos = now
                        listener.onItemUpdated(
                            active.item.copy(
                                transferredBytes = active.written,
                                speedBytesPerSecond = active.speed
                            )
                        )
                    }
                }
                ShikProtocol.FRAME_ITEM_ABORT -> {
                    val wireSeq = input.readInt()
                    val state = incomingBySeq.remove(wireSeq)
                    incomingAbortedSeqs.remove(wireSeq)
                    if (state != null) {
                        cumulativeIncomingBytes =
                            (cumulativeIncomingBytes - state.item.sizeBytes).coerceAtLeast(0L)
                        runCatching { state.output.close() }
                        runCatching { state.partFile.delete() }
                        listener.onItemUpdated(
                            state.item.copy(status = ItemStatus.CANCELLED, transferredBytes = state.written)
                        )
                    }
                    sendControlFrame(ShikProtocol.FRAME_ITEM_DONE_ACK, wireSeq, 1)
                }
                ShikProtocol.FRAME_ITEM_EOF -> {
                    val wireSeq = input.readInt()
                    val wasAborted = incomingAbortedSeqs.remove(wireSeq)
                    val state = incomingBySeq.remove(wireSeq)
                    if (state == null && wasAborted) {
                        sendControlFrame(ShikProtocol.FRAME_ITEM_DONE_ACK, wireSeq, 1)
                        continue
                    }
                    val active = state ?: throw IOException("Received EOF for unknown item $wireSeq.")
                    var ok = false
                    try {
                        active.output.close()
                        require(active.written == active.item.sizeBytes) {
                            "Decrypted file size does not match metadata."
                        }
                        if (active.finalFile.exists()) active.finalFile.delete()
                        ok = active.partFile.renameTo(active.finalFile)
                        if (!ok) { // جابه‌جایی بین درایوها
                            active.partFile.copyTo(active.finalFile, overwrite = true)
                            active.partFile.delete()
                            ok = true
                        }
                    } catch (e: Exception) {
                        runCatching { active.partFile.delete() }
                        listener.onStatus("ذخیره ${active.item.name} ناموفق بود: ${e.message}")
                    }
                    listener.onItemUpdated(
                        active.item.copy(
                            status = if (ok) ItemStatus.COMPLETED else ItemStatus.FAILED,
                            transferredBytes = active.written,
                            speedBytesPerSecond = 0L,
                            savedPath = if (ok) active.finalFile.absolutePath else null
                        )
                    )
                    sendControlFrame(ShikProtocol.FRAME_ITEM_DONE_ACK, wireSeq, if (ok) 1 else 0)
                }
                else -> throw IOException("Unexpected transfer frame type: $frameType")
            }
        }
    }

    private fun skipFully(input: DataInputStream, bytes: Int) {
        var remaining = bytes
        val buffer = ByteArray(minOf(64 * 1024, bytes))
        while (remaining > 0) {
            val read = input.read(buffer, 0, minOf(buffer.size, remaining))
            if (read < 0) throw EOFException()
            remaining -= read
        }
    }

    private fun uniqueFile(dir: File, name: String): File {
        var candidate = File(dir, name)
        if (!candidate.exists()) return candidate
        val base = name.substringBeforeLast('.', name)
        val ext = name.substringAfterLast('.', "")
        var index = 1
        while (candidate.exists()) {
            candidate = File(dir, if (ext.isEmpty()) "$base ($index)" else "$base ($index).$ext")
            index++
        }
        return candidate
    }
}

/** دست‌دهی دو طرف و ساخت سوکت جلسه. */
object ShikHandshake {
    private val random = SecureRandom()

    /**
     * سمت میزبان: چالش می‌فرستد و اثبات مهمان را بررسی می‌کند.
     * اگر اتصال فقط یک پروب خالی باشد (مثل پروب LAN گوشی) null با [probe]=true برمی‌گردد
     * تا به‌عنوان تلاش ناموفق شمرده نشود.
     */
    class HostResult(val sessionKey: ByteArray?, val wasProbe: Boolean)

    fun authenticateHost(streams: ShikStreams, nonce: ByteArray, expectedKey: ByteArray): HostResult {
        val input = streams.input
        val output = streams.output
        val challenge = ByteArray(SessionCrypto.CHALLENGE_BYTES).also(random::nextBytes)
        output.write(ShikProtocol.MAGIC)
        output.writeInt(ShikProtocol.PROTOCOL_VERSION)
        output.write(nonce)
        output.write(challenge)
        output.flush()
        val magic = ByteArray(ShikProtocol.MAGIC.size)
        try {
            input.readFully(magic)
        } catch (_: EOFException) {
            return HostResult(null, wasProbe = true)
        } catch (_: IOException) {
            return HostResult(null, wasProbe = true)
        }
        if (!magic.contentEquals(ShikProtocol.MAGIC)) return HostResult(null, wasProbe = false)
        return try {
            if (input.readInt() != ShikProtocol.PROTOCOL_VERSION) return HostResult(null, wasProbe = false)
            val suppliedNonce = ByteArray(ShikProtocol.NONCE_BYTES)
            input.readFully(suppliedNonce)
            val proof = ByteArray(ShikProtocol.PROOF_BYTES)
            input.readFully(proof)
            val expected = SessionCrypto.clientProof(expectedKey, nonce, challenge)
            val valid = SessionCrypto.constantTimeEquals(suppliedNonce, nonce) &&
                SessionCrypto.constantTimeEquals(expected, proof)
            expected.fill(0)
            suppliedNonce.fill(0)
            proof.fill(0)
            if (!valid) {
                output.writeByte(0)
                output.flush()
                return HostResult(null, wasProbe = false)
            }
            val serverProof = SessionCrypto.serverProof(expectedKey, nonce, challenge)
            output.writeByte(1)
            output.write(serverProof)
            output.flush()
            serverProof.fill(0)
            HostResult(expectedKey.copyOf(), wasProbe = false)
        } catch (_: EOFException) {
            HostResult(null, wasProbe = false)
        } finally {
            challenge.fill(0)
        }
    }

    /** سمت مهمان: به میزبان وصل می‌شود و اثبات دوطرفه را کامل می‌کند. */
    fun connectAsClient(host: String, port: Int, nonce: ByteArray, sessionKey: ByteArray): ShikStreams {
        val socket = Socket()
        socket.tcpNoDelay = true
        runCatching { socket.sendBufferSize = 1024 * 1024 }
        runCatching { socket.receiveBufferSize = 1024 * 1024 }
        socket.connect(InetSocketAddress(host, port), 15_000)
        socket.soTimeout = ShikProtocol.HANDSHAKE_TIMEOUT_MS
        val streams = ShikStreams.fromSocket(socket)
        val input = streams.input
        val output = streams.output
        val magic = ByteArray(ShikProtocol.MAGIC.size)
        input.readFully(magic)
        require(magic.contentEquals(ShikProtocol.MAGIC) && input.readInt() == ShikProtocol.PROTOCOL_VERSION) {
            "طرف مقابل نسخه ناسازگار شیک است."
        }
        val receiverNonce = ByteArray(ShikProtocol.NONCE_BYTES)
        input.readFully(receiverNonce)
        require(SessionCrypto.constantTimeEquals(nonce, receiverNonce)) {
            "چالش طرف مقابل مربوط به QR دیگری است."
        }
        val challenge = ByteArray(SessionCrypto.CHALLENGE_BYTES)
        input.readFully(challenge)
        val proof = SessionCrypto.clientProof(sessionKey, nonce, challenge)
        output.write(ShikProtocol.MAGIC)
        output.writeInt(ShikProtocol.PROTOCOL_VERSION)
        output.write(nonce)
        output.write(proof)
        output.flush()
        proof.fill(0)
        receiverNonce.fill(0)
        val accepted = input.readUnsignedByte()
        if (accepted != 1) {
            challenge.fill(0)
            runCatching { socket.close() }
            throw SecurityException("میزبان اتصال را رد کرد؛ QR تازه بسازید.")
        }
        val serverProof = ByteArray(ShikProtocol.PROOF_BYTES)
        input.readFully(serverProof)
        val expected = SessionCrypto.serverProof(sessionKey, nonce, challenge)
        val valid = SessionCrypto.constantTimeEquals(expected, serverProof)
        expected.fill(0)
        serverProof.fill(0)
        challenge.fill(0)
        if (!valid) {
            runCatching { socket.close() }
            throw SecurityException("احراز هویت میزبان ناموفق بود.")
        }
        socket.soTimeout = ShikProtocol.SOCKET_READ_TIMEOUT_MS
        return streams
    }

    /** شنونده میزبان روی پورت پیش‌فرض یا یک پورت آزاد؛ پورت واقعی برگردانده می‌شود. */
    fun openListener(preferredPort: Int = ShikProtocol.DEFAULT_PORT): ServerSocket {
        val server = ServerSocket()
        server.reuseAddress = true
        try {
            server.bind(InetSocketAddress("0.0.0.0", preferredPort), 8)
        } catch (_: IOException) {
            server.bind(InetSocketAddress("0.0.0.0", 0), 8)
        }
        return server
    }
}
