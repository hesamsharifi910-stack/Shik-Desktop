package com.shik.desktop

import androidx.compose.runtime.remember
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import androidx.compose.ui.window.rememberWindowState
import com.shik.desktop.ui.ShikController
import com.shik.desktop.ui.ShikDesktopApp
import java.awt.datatransfer.DataFlavor
import java.awt.dnd.DnDConstants
import java.awt.dnd.DropTarget
import java.awt.dnd.DropTargetAdapter
import java.awt.dnd.DropTargetDropEvent
import java.io.File

/**
 * نقطه شروع شیک دسکتاپ.
 * کشیدن و رها کردن فایل روی پنجره با DropTarget خود AWT انجام می‌شود تا روی ویندوز مطمئن کار کند.
 */
fun main() = application {
    val controller = remember { ShikController() }
    Window(
        onCloseRequest = {
            controller.disconnect()
            exitApplication()
        },
        title = "شیک — Shik Desktop",
        state = rememberWindowState(width = 1080.dp, height = 720.dp)
    ) {
        window.dropTarget = DropTarget(window, object : DropTargetAdapter() {
            override fun drop(event: DropTargetDropEvent) {
                try {
                    event.acceptDrop(DnDConstants.ACTION_COPY)
                    val transferable = event.transferable
                    if (transferable.isDataFlavorSupported(DataFlavor.javaFileListFlavor)) {
                        @Suppress("UNCHECKED_CAST")
                        val files = transferable.getTransferData(DataFlavor.javaFileListFlavor)
                            as List<File>
                        // پوشه‌ها فعلاً پشتیبانی نمی‌شوند؛ فقط فایل‌ها صف می‌شوند.
                        controller.addFiles(files.filter { it.isFile })
                        event.dropComplete(true)
                    } else {
                        event.dropComplete(false)
                    }
                } catch (_: Exception) {
                    event.dropComplete(false)
                }
            }
        })
        ShikDesktopApp(controller)
    }
}
