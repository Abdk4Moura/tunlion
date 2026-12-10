package com.tunlion.android

import androidx.compose.foundation.layout.fillMaxWidth
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.print.PrintHelper

/** Strings for the printed recovery sheet (spec §22.1, R-B). */
internal object SheetStrings {
    const val PRINT = "Print a recovery sheet"
    const val WARN_TITLE = "Print only to a printer you trust"
    const val WARN = "Saving as a PDF or a cloud printer keeps a copy you will have to delete."
    const val GO = "Print"
    const val CANCEL = "Cancel"
    const val ON_SHEET = "Anyone with this sheet can take over your devices. Keep it where you keep your passport."
    const val HEADING = "tunlion recovery words"
}

/**
 * The sheet, drawn on the phone: the 12 words, a QR carrying exactly those
 * words, the date and one warning. It goes only to Android's print dialog.
 */
internal fun recoverySheet(phrase: String): Bitmap {
    val w = 1240; val h = 1754 // A4 at 150 dpi
    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
    val c = Canvas(bmp)
    c.drawColor(android.graphics.Color.WHITE)
    val ink = Paint().apply { color = android.graphics.Color.BLACK; isAntiAlias = true }
    val title = Paint(ink).apply { textSize = 56f; typeface = Typeface.DEFAULT_BOLD }
    val mono = Paint(ink).apply { textSize = 44f; typeface = Typeface.MONOSPACE }
    val small = Paint(ink).apply { textSize = 30f }
    c.drawText(SheetStrings.HEADING, 100f, 160f, title)
    c.drawText(java.text.SimpleDateFormat("d MMM yyyy", java.util.Locale.UK).format(java.util.Date()), 100f, 220f, small)
    val words = phrase.trim().split(Regex("\\s+"))
    words.forEachIndexed { i, word ->
        val col = i / 6; val row = i % 6
        c.drawText("${i + 1}. $word", 100f + col * 500f, 340f + row * 80f, mono)
    }
    // The QR: exactly the words, space-separated, nothing more.
    val bits = com.google.zxing.qrcode.QRCodeWriter().encode(words.joinToString(" "), com.google.zxing.BarcodeFormat.QR_CODE, 0, 0,
        mapOf(com.google.zxing.EncodeHintType.MARGIN to 0))
    val size = 560f; val cell = size / bits.width; val left = (w - size) / 2f; val top = 900f
    for (y in 0 until bits.height) for (x in 0 until bits.width) if (bits.get(x, y))
        c.drawRect(left + x * cell, top + y * cell, left + (x + 1) * cell + 0.5f, top + (y + 1) * cell + 0.5f, ink)
    val text = android.text.StaticLayout.Builder.obtain(SheetStrings.ON_SHEET, 0, SheetStrings.ON_SHEET.length,
        android.text.TextPaint(small), w - 200).build()
    c.save(); c.translate(100f, 1560f); text.draw(c); c.restore()
    return bmp
}

/** The print action with its one warning first; the sheet goes to the system print dialog only. */
@Composable
internal fun PrintSheetAction(phrase: String) {
    val tl = LocalTl.current
    val context = LocalContext.current
    var asking by remember { mutableStateOf(false) }
    QuietLink(SheetStrings.PRINT, androidx.compose.ui.Modifier.fillMaxWidth()) { asking = true }
    if (asking) AlertDialog(onDismissRequest = { asking = false },
        title = { Text(SheetStrings.WARN_TITLE) }, text = { Text(SheetStrings.WARN) },
        confirmButton = { TextButton(onClick = {
            asking = false
            PrintHelper(context).apply { scaleMode = PrintHelper.SCALE_MODE_FIT }.printBitmap("tunlion recovery sheet", recoverySheet(phrase))
        }) { Text(SheetStrings.GO, color = tl.ink) } },
        dismissButton = { TextButton(onClick = { asking = false }) { Text(SheetStrings.CANCEL, color = tl.ink) } })
}
