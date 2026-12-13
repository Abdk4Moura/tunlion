package com.tunlion.android

import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Paint
import androidx.compose.foundation.Canvas as ComposeCanvas
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import java.io.File
import kotlin.math.min
import kotlin.math.roundToInt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

/**
 * Shake to review, debug builds only. The shot is this app's own window (the
 * caller copies it with PixelCopy, never a system screencap). Tap the shot to
 * drop numbered pins, write a note (the keyboard's microphone works for voice),
 * Send. Send writes feedback-<time>.json and .png into the app's own external
 * files dir; the review loop pulls them over adb. No network.
 */
class DebugReview : ReviewHook {
    @Composable
    override fun Editor(shot: Bitmap, screen: String, onDismiss: () -> Unit) {
        val tl = LocalTl.current
        val context = LocalContext.current
        val view = LocalView.current
        val scope = rememberCoroutineScope()
        val pins = remember { mutableStateListOf<Offset>() }
        var note by remember { mutableStateOf("") }
        var sent by remember { mutableStateOf(false) }
        var sending by remember { mutableStateOf(false) }
        val image = remember(shot) { shot.asImageBitmap() }
        Dialog(onDismissRequest = { if (!sending) onDismiss() }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
            Box(Modifier.fillMaxSize().background(tl.bg)) {
                Column(Modifier.fillMaxSize().windowInsetsPadding(WindowInsets.safeDrawing).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Review this screen", style = TlType.title, color = tl.ink)
                    Text("Tap the picture to drop a numbered pin. $screen", style = TlType.small, color = tl.sub)
                    var size by remember { mutableStateOf(IntSize.Zero) }
                    val scale = if (size.width == 0) 1f else min(size.width.toFloat() / shot.width, size.height.toFloat() / shot.height)
                    val origin = Offset((size.width - shot.width * scale) / 2f, (size.height - shot.height * scale) / 2f)
                    ComposeCanvas(Modifier.fillMaxWidth().weight(1f).background(tl.soft).onSizeChanged { size = it }
                        .pointerInput(scale, origin) {
                            detectTapGestures { p ->
                                val x = (p.x - origin.x) / scale; val y = (p.y - origin.y) / scale
                                if (x in 0f..shot.width.toFloat() && y in 0f..shot.height.toFloat()) pins.add(Offset(x, y))
                            }
                        }) {
                        drawImage(image, dstOffset = IntOffset(origin.x.roundToInt(), origin.y.roundToInt()),
                            dstSize = IntSize((shot.width * scale).roundToInt().coerceAtLeast(1), (shot.height * scale).roundToInt().coerceAtLeast(1)))
                        pins.forEachIndexed { i, p ->
                            val c = origin + p * scale
                            drawCircle(Color(0xFFD55C13), 13.dp.toPx(), c)
                            drawContext.canvas.nativeCanvas.drawText("${i + 1}", c.x, c.y + 5.dp.toPx(),
                                Paint().apply { color = android.graphics.Color.WHITE; textSize = 14.dp.toPx(); textAlign = Paint.Align.CENTER; isFakeBoldText = true })
                        }
                    }
                    TlField(note, { note = it.take(4000) }, "What should change?",
                        enabled = !sending && !sent, minLines = 2, maxLines = 5,
                        keyboard = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences))
                    if (sent) Text("Sent to the review loop", style = TlType.body, color = tl.ok)
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                        QuietLink(if (sent) "Close" else "Cancel") { if (!sending) onDismiss() }
                        if (pins.isNotEmpty() && !sent) QuietLink("Undo pin") { pins.removeAt(pins.lastIndex) }
                        Spacer(Modifier.weight(1f))
                        PrimaryButton("Send", busy = sending,
                            enabled = !sending && !sent && (note.isNotBlank() || pins.isNotEmpty()),
                            modifier = Modifier.widthIn(min = 120.dp)) {
                            sending = true
                            scope.launch {
                                val ok = withContext(Dispatchers.IO) { runCatching { write(context, shot, screen, note.trim(), pins.toList()) }.isSuccess }
                                sending = false
                                if (ok) { sent = true; tick(view, strong = true); delay(900); onDismiss() }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun write(context: android.content.Context, shot: Bitmap, screen: String, note: String, pins: List<Offset>) {
        val dir = File(context.getExternalFilesDir(null), "feedback").apply { mkdirs() }
        val stamp = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.ROOT).format(java.util.Date())
        // The pins are drawn into the picture too, so it reads without the JSON.
        val marked = shot.copy(Bitmap.Config.ARGB_8888, true)
        val canvas = Canvas(marked)
        val dot = Paint().apply { color = android.graphics.Color.rgb(0xD5, 0x5C, 0x13); isAntiAlias = true }
        val num = Paint().apply { color = android.graphics.Color.WHITE; textSize = 36f; textAlign = Paint.Align.CENTER; isFakeBoldText = true; isAntiAlias = true }
        pins.forEachIndexed { i, p -> canvas.drawCircle(p.x, p.y, 30f, dot); canvas.drawText("${i + 1}", p.x, p.y + 12f, num) }
        File(dir, "feedback-$stamp.png.part").outputStream().use { marked.compress(Bitmap.CompressFormat.PNG, 100, it) }
        File(dir, "feedback-$stamp.png.part").renameTo(File(dir, "feedback-$stamp.png"))
        val json = JSONObject().put("time", stamp).put("screen", screen).put("note", note)
            .put("build", context.getString(R.string.build_sha))
            .put("pins", JSONArray(pins.mapIndexed { i, p -> JSONObject().put("n", i + 1).put("x", p.x.roundToInt()).put("y", p.y.roundToInt()) }))
        // The JSON last: the loop treats its arrival as "this note is complete".
        File(dir, "feedback-$stamp.json.part").writeText(json.toString(2))
        File(dir, "feedback-$stamp.json.part").renameTo(File(dir, "feedback-$stamp.json"))
    }
}
