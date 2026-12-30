package com.shik.desktop.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.toComposeImageBitmap
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.platform.Font
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import com.shik.desktop.protocol.ItemDirection
import com.shik.desktop.protocol.ItemStatus
import com.shik.desktop.protocol.TransferItem
import java.awt.image.BufferedImage
import java.io.File
import javax.swing.JFileChooser

// رنگ‌های شیک موبایل (تم روشن یخی) تا نسخه ویندوز شبیه گوشی باشد.
private val ShikPrimary = Color(0xFF1E50FF)
private val ShikSecondary = Color(0xFF48DFFF)
private val ShikBackground = Color(0xFFF4F7FE)
private val ShikOnBackground = Color(0xFF10204A)
private val ShikSurfaceVariant = Color(0xFFE7F2FF)
private val ShikMuted = Color(0xFF66759B)
private val ShikError = Color(0xFFDC2626)

private val ShikColorScheme = lightColorScheme(
    primary = ShikPrimary,
    onPrimary = Color.White,
    secondary = ShikSecondary,
    onSecondary = Color(0xFF0038FF),
    background = ShikBackground,
    onBackground = ShikOnBackground,
    surface = Color.White,
    onSurface = ShikOnBackground,
    surfaceVariant = ShikSurfaceVariant,
    onSurfaceVariant = ShikMuted,
    error = ShikError
)

@Composable
fun ShikDesktopApp(controller: ShikController) {
    val vazirmatn = remember {
        runCatching { FontFamily(Font("fonts/Vazirmatn.ttf")) }.getOrNull()
    }
    MaterialTheme(colorScheme = ShikColorScheme) {
        CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
            Surface(modifier = Modifier.fillMaxSize(), color = ShikBackground) {
                Row(modifier = Modifier.fillMaxSize()) {
                    SidePanel(controller, vazirmatn)
                    MainPanel(controller, vazirmatn, Modifier.weight(1f))
                }
            }
        }
    }
}

@Composable
private fun textStyle(font: FontFamily?, size: Int, weight: FontWeight = FontWeight.Normal) =
    androidx.compose.ui.text.TextStyle(
        fontFamily = font,
        fontSize = size.sp,
        fontWeight = weight,
        color = ShikOnBackground
    )

@Composable
private fun SidePanel(controller: ShikController, font: FontFamily?) {
    Column(
        modifier = Modifier
            .width(320.dp)
            .fillMaxHeight()
            .background(Color.White)
            .verticalScroll(rememberScrollState())
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(
                modifier = Modifier
                    .size(52.dp)
                    .clip(RoundedCornerShape(16.dp))
                    .background(ShikPrimary),
                contentAlignment = Alignment.Center
            ) {
                Text("ش", style = textStyle(font, 28, FontWeight.Bold).copy(color = Color.White))
            }
            Spacer(Modifier.width(12.dp))
            Column {
                Text("شیک", style = textStyle(font, 26, FontWeight.Bold))
                Text("نسخه ویندوز", style = textStyle(font, 13).copy(color = ShikMuted))
            }
        }

        // وضعیت اتصال
        val (dotColor, stateText) = when (controller.state) {
            ConnectionState.CONNECTED ->
                Color(0xFF16A34A) to "متصل به ${controller.peerName ?: "دستگاه مقابل"}"
            ConnectionState.WAITING -> Color(0xFFF59E0B) to "منتظر اتصال…"
            ConnectionState.CONNECTING -> Color(0xFFF59E0B) to "در حال اتصال…"
            ConnectionState.EXPIRED -> ShikError to "QR منقضی شد"
            ConnectionState.ERROR -> ShikError to "خطا"
            ConnectionState.IDLE -> ShikMuted to "متصل نیست"
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Box(Modifier.size(10.dp).clip(CircleShape).background(dotColor))
            Spacer(Modifier.width(8.dp))
            Text(stateText, style = textStyle(font, 14, FontWeight.Bold))
        }
        Text(controller.statusMessage, style = textStyle(font, 13).copy(color = ShikMuted))

        // انتخاب نقش
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(ShikSurfaceVariant)
                .padding(4.dp)
        ) {
            ModeTab("میزبان (دریافت)", controller.mode == AppMode.HOST, font, Modifier.weight(1f)) {
                controller.mode = AppMode.HOST
            }
            ModeTab("مهمان (اتصال)", controller.mode == AppMode.CLIENT, font, Modifier.weight(1f)) {
                controller.mode = AppMode.CLIENT
            }
        }

        OutlinedTextField(
            value = controller.displayName,
            onValueChange = { controller.displayName = it },
            label = { Text("نام این دستگاه", style = textStyle(font, 13)) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = controller.password,
            onValueChange = { controller.password = it },
            label = {
                Text(
                    if (controller.mode == AppMode.HOST) "رمز اتصال (حداقل ۸ نویسه)"
                    else "رمز اتصال میزبان",
                    style = textStyle(font, 13)
                )
            },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )

        if (controller.state == ConnectionState.CONNECTED ||
            controller.state == ConnectionState.WAITING ||
            controller.state == ConnectionState.CONNECTING
        ) {
            OutlinedButton(
                onClick = { controller.disconnect() },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("قطع اتصال", style = textStyle(font, 15, FontWeight.Bold).copy(color = ShikError))
            }
        } else if (controller.mode == AppMode.HOST) {
            Button(
                onClick = { controller.startHosting() },
                modifier = Modifier.fillMaxWidth().height(48.dp),
                colors = ButtonDefaults.buttonColors(containerColor = ShikPrimary)
            ) {
                Text("ساخت QR و انتظار", style = textStyle(font, 16, FontWeight.Bold).copy(color = Color.White))
            }
        } else {
            Button(
                onClick = { controller.connectAsClient() },
                modifier = Modifier.fillMaxWidth().height(48.dp),
                colors = ButtonDefaults.buttonColors(containerColor = ShikPrimary)
            ) {
                Text("اتصال", style = textStyle(font, 16, FontWeight.Bold).copy(color = Color.White))
            }
        }

        Spacer(Modifier.height(4.dp))
        Text("پوشه ذخیره فایل‌های دریافتی", style = textStyle(font, 13, FontWeight.Bold))
        Text(
            controller.saveDir.absolutePath,
            style = textStyle(font, 12).copy(color = ShikMuted)
        )
        OutlinedButton(
            onClick = {
                chooseDirectory(controller.saveDir)?.let { controller.saveDir = it }
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("تغییر پوشه", style = textStyle(font, 14))
        }

        Spacer(Modifier.height(4.dp))
        Text(
            "هر دو دستگاه باید روی یک وای‌فای باشند. انتقال رمزنگاری‌شده و دوطرفه است؛ " +
                "بعد از اتصال، هر دو طرف هم‌زمان می‌توانند فایل بفرستند و بگیرند.",
            style = textStyle(font, 12).copy(color = ShikMuted)
        )
    }
}

@Composable
private fun ModeTab(
    label: String,
    selected: Boolean,
    font: FontFamily?,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .background(if (selected) Color.White else Color.Transparent)
            .clickable { onClick() }
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            label,
            style = textStyle(font, 14, if (selected) FontWeight.Bold else FontWeight.Normal)
                .copy(color = if (selected) ShikPrimary else ShikMuted)
        )
    }
}

@Composable
private fun MainPanel(controller: ShikController, font: FontFamily?, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .fillMaxHeight()
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        if (controller.mode == AppMode.HOST) {
            HostCard(controller, font)
        } else {
            ClientCard(controller, font)
        }
        DropZone(controller, font)
        if (controller.pendingFiles.isNotEmpty()) {
            PendingFilesCard(controller, font)
        }
        Text("انتقال‌ها", style = textStyle(font, 17, FontWeight.Bold))
        if (controller.items.isEmpty()) {
            Text(
                "هنوز فایلی ردوبدل نشده است.",
                style = textStyle(font, 13).copy(color = ShikMuted)
            )
        }
        LazyColumn(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            items(controller.items, key = { it.id }) { item ->
                TransferItemCard(item, font) { controller.cancelItem(item) }
            }
        }
    }
}

@Composable
private fun HostCard(controller: ShikController, font: FontFamily?) {
    val clipboard = LocalClipboardManager.current
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White)
    ) {
        Row(
            modifier = Modifier.padding(18.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            val envelope = controller.qrEnvelope
            if (envelope != null && controller.state == ConnectionState.WAITING) {
                val bitmap = remember(envelope) { qrBitmap(envelope, 220) }
                Image(bitmap, contentDescription = "QR اتصال", modifier = Modifier.size(190.dp))
                Spacer(Modifier.width(18.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("با گوشی اسکن کن", style = textStyle(font, 18, FontWeight.Bold))
                    Text(
                        "در شیک گوشی، اسکن QR را بزن و رمز اتصال را وارد کن. " +
                            "برای لپ‌تاپ دیگر، متن QR را کپی و در حالت مهمان بچسبان.",
                        style = textStyle(font, 13).copy(color = ShikMuted)
                    )
                    controller.lanAddress?.let {
                        Text("آدرس این دستگاه: $it", style = textStyle(font, 13))
                    }
                    Text(
                        "اعتبار QR: ${controller.qrSecondsLeft} ثانیه",
                        style = textStyle(font, 13, FontWeight.Bold)
                            .copy(color = if (controller.qrSecondsLeft <= 30) ShikError else ShikPrimary)
                    )
                    OutlinedButton(onClick = { clipboard.setText(AnnotatedString(envelope)) }) {
                        Text("کپی متن QR", style = textStyle(font, 14))
                    }
                }
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("حالت میزبان", style = textStyle(font, 18, FontWeight.Bold))
                    Text(
                        "رمز اتصال را در پنل کناری وارد کن و «ساخت QR و انتظار» را بزن. " +
                            "گوشی یا لپ‌تاپ دیگر با اسکن QR یا چسباندن متن آن وصل می‌شود.",
                        style = textStyle(font, 13).copy(color = ShikMuted)
                    )
                }
            }
        }
    }
}

@Composable
private fun ClientCard(controller: ShikController, font: FontFamily?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White)
    ) {
        Column(
            modifier = Modifier.padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("اتصال به میزبان", style = textStyle(font, 18, FontWeight.Bold))
            Text(
                "متن QR میزبان (گوشی یا لپ‌تاپ) را اینجا بچسبان و رمز اتصالش را در پنل کناری وارد کن. " +
                    "اگر میزبان گوشی است و هات‌اسپات ساخته، اول از تنظیمات وای‌فای ویندوز به هات‌اسپات گوشی وصل شو.",
                style = textStyle(font, 13).copy(color = ShikMuted)
            )
            OutlinedTextField(
                value = controller.pastedEnvelope,
                onValueChange = { controller.pastedEnvelope = it },
                label = { Text("متن QR میزبان", style = textStyle(font, 13)) },
                modifier = Modifier.fillMaxWidth().height(96.dp),
                maxLines = 4
            )
        }
    }
}

@Composable
private fun DropZone(controller: ShikController, font: FontFamily?) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .background(ShikSurfaceVariant)
            .border(2.dp, ShikSecondary, RoundedCornerShape(20.dp))
            .clickable {
                chooseFiles()?.let { controller.addFiles(it) }
            }
            .padding(vertical = 22.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                if (controller.isConnected) "فایل‌ها را اینجا رها کن تا ارسال شوند"
                else "فایل‌ها را اینجا رها کن؛ بعد از اتصال ارسال می‌شوند",
                style = textStyle(font, 16, FontWeight.Bold).copy(color = ShikPrimary)
            )
            Text(
                "یا کلیک کن و از پنجره انتخاب فایل بردار",
                style = textStyle(font, 13).copy(color = ShikMuted)
            )
        }
    }
}

@Composable
private fun PendingFilesCard(controller: ShikController, font: FontFamily?) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Text(
                "آماده ارسال (${controller.pendingFiles.size} فایل)",
                style = textStyle(font, 15, FontWeight.Bold)
            )
            controller.pendingFiles.forEach { file ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        "${file.name} • ${formatBytes(file.length())}",
                        style = textStyle(font, 13),
                        modifier = Modifier.weight(1f)
                    )
                    TextButton(onClick = { controller.removePending(file) }) {
                        Text("حذف", style = textStyle(font, 13).copy(color = ShikError))
                    }
                }
            }
        }
    }
}

@Composable
private fun TransferItemCard(item: TransferItem, font: FontFamily?, onCancel: () -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White)
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(
                    if (item.direction == ItemDirection.OUTGOING) "⬆" else "⬇",
                    style = textStyle(font, 16, FontWeight.Bold).copy(color = ShikPrimary)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    item.name,
                    style = textStyle(font, 15, FontWeight.Bold),
                    modifier = Modifier.weight(1f),
                    maxLines = 1
                )
                Text(formatBytes(item.sizeBytes), style = textStyle(font, 13).copy(color = ShikMuted))
            }
            if (item.status == ItemStatus.TRANSFERRING || item.status == ItemStatus.QUEUED) {
                val progress = if (item.sizeBytes > 0) {
                    (item.transferredBytes.toFloat() / item.sizeBytes).coerceIn(0f, 1f)
                } else 0f
                LinearProgressIndicator(
                    progress = { progress },
                    modifier = Modifier.fillMaxWidth().height(8.dp).clip(RoundedCornerShape(4.dp)),
                    color = ShikPrimary,
                    trackColor = ShikSurfaceVariant
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                val speed = formatSpeed(item.speedBytesPerSecond)
                Text(
                    itemStatusText(item) +
                        " • ${formatBytes(item.transferredBytes)} از ${formatBytes(item.sizeBytes)}" +
                        if (speed.isNotEmpty()) " • $speed" else "",
                    style = textStyle(font, 12).copy(color = ShikMuted),
                    modifier = Modifier.weight(1f)
                )
                if (item.status == ItemStatus.TRANSFERRING || item.status == ItemStatus.QUEUED) {
                    TextButton(onClick = onCancel) {
                        Text("لغو", style = textStyle(font, 13).copy(color = ShikError))
                    }
                }
                if (item.status == ItemStatus.COMPLETED && item.savedPath != null) {
                    TextButton(onClick = { openInExplorer(item.savedPath) }) {
                        Text("نمایش در پوشه", style = textStyle(font, 13).copy(color = ShikPrimary))
                    }
                }
            }
        }
    }
}

private fun openInExplorer(path: String) {
    runCatching {
        val file = File(path)
        if (System.getProperty("os.name").lowercase().contains("win")) {
            ProcessBuilder("explorer.exe", "/select,", file.absolutePath).start()
        } else {
            java.awt.Desktop.getDesktop().open(file.parentFile)
        }
    }
}

private fun chooseFiles(): List<File>? {
    val chooser = JFileChooser().apply {
        isMultiSelectionEnabled = true
        dialogTitle = "انتخاب فایل برای ارسال با شیک"
    }
    return if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) {
        chooser.selectedFiles.toList()
    } else null
}

private fun chooseDirectory(current: File): File? {
    val chooser = JFileChooser(current).apply {
        fileSelectionMode = JFileChooser.DIRECTORIES_ONLY
        dialogTitle = "پوشه ذخیره فایل‌های دریافتی"
    }
    return if (chooser.showOpenDialog(null) == JFileChooser.APPROVE_OPTION) {
        chooser.selectedFile
    } else null
}

/** ساخت تصویر QR با ZXing، همان کتابخانه نسخه موبایل. */
private fun qrBitmap(content: String, size: Int): ImageBitmap {
    val hints = mapOf(
        EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
        EncodeHintType.MARGIN to 1,
        EncodeHintType.CHARACTER_SET to "UTF-8"
    )
    val matrix = MultiFormatWriter().encode(content, BarcodeFormat.QR_CODE, size, size, hints)
    val image = BufferedImage(size, size, BufferedImage.TYPE_INT_RGB)
    for (x in 0 until size) {
        for (y in 0 until size) {
            image.setRGB(x, y, if (matrix[x, y]) 0xFF10204A.toInt() else 0xFFFFFFFF.toInt())
        }
    }
    return image.toComposeImageBitmap()
}
