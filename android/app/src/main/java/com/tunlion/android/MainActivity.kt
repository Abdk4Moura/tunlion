package com.tunlion.android

import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.*

class MainActivity : FragmentActivity() {
    /** Code from a join link (https://tunlion.net/j#<code>) that opened this activity. */
    private var openedJoinCode by mutableStateOf<String?>(null)

    private fun handleJoinIntent(intent: android.content.Intent?) {
        openedJoinCode = intent?.takeIf { it.action == android.content.Intent.ACTION_VIEW }
            ?.data?.let { (JoinEntry.classify(it.toString()) as? JoinEntry.Input.PairingCode)?.code }
    }

    override fun onNewIntent(intent: android.content.Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleJoinIntent(intent)
    }

    private var feedbackEnabled by mutableStateOf(true)
    private var feedbackImage by mutableStateOf<android.graphics.Bitmap?>(null)
    private var capturing = false
    private var resumed = false
    private var sensitiveScreen = false
    private lateinit var shake: FeedbackShake

    override fun onCreate(savedInstanceState: Bundle?) {
        // Draw behind the system bars; each screen pads by the insets it needs.
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        feedbackEnabled = getPreferences(MODE_PRIVATE).getBoolean("shake_feedback", true)
        handleJoinIntent(intent)
        shake = FeedbackShake(this) { openFeedback() }
        setContent {
            val core = remember { demoCore() ?: NativeTunlionCore.get(this.applicationContext) }
            TunlionTheme {
                TunlionApp(core, feedbackEnabled,
                    onFeedbackEnabled = { enabled ->
                        feedbackEnabled = enabled
                        getPreferences(MODE_PRIVATE).edit().putBoolean("shake_feedback", enabled).apply()
                        shake.stop()
                        if (enabled && resumed) shake.start()
                    }, onFeedback = { openFeedback() }, onSensitiveScreen = { sensitiveScreen = it },
                    openedJoinCode = openedJoinCode,
                    demoScreen = if (core is NativeTunlionCore) null else intent.getStringExtra("tl.demo.screen"))
                val review = remember { reviewHook((applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0) }
                feedbackImage?.let { image ->
                    if (review != null) review.Editor(image, CurrentScreen.name, onDismiss = { feedbackImage = null })
                    else FeedbackEditor(image, onDismiss = { feedbackImage = null },
                        onShare = { crop, comment -> shareFeedback(this, crop, comment) })
                }
            }
        }
    }

    /**
     * The design-loop demo: only in a debuggable build, only when asked for
     * (`--ez tl.demo true`), only if the debug-only class is compiled in, and
     * only when [DEMO_FILE] exists in this app's own external files folder,
     * which adb can create and other apps cannot (scoped storage, Android 11+).
     * So an outside app that launches this activity can never show demo cards.
     */
    private fun demoCore(): TunlionCore? {
        val debuggable = (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val enabledHere = java.io.File(getExternalFilesDir(null), DEMO_FILE).exists()
        if (!demoAllowed(debuggable, intent.getBooleanExtra("tl.demo", false), enabledHere)) return null
        return try { Class.forName("com.tunlion.android.DemoCore").getDeclaredConstructor().newInstance() as TunlionCore }
            catch (_: ReflectiveOperationException) { null }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        FrontActivity.set(this)
        if (feedbackEnabled) shake.start()
    }

    override fun onPause() {
        resumed = false
        if (FrontActivity.get() === this) FrontActivity.set(null)
        shake.stop()
        super.onPause()
    }

    override fun onDestroy() {
        if (FrontActivity.get() === this) FrontActivity.set(null)
        super.onDestroy()
    }

    private fun openFeedback() {
        if (sensitiveScreen) {
            android.widget.Toast.makeText(this, "Feedback capture is paused while recovery words are visible.", android.widget.Toast.LENGTH_SHORT).show()
            return
        }
        if (!resumed || capturing || feedbackImage != null) return
        capturing = true
        captureFeedback(this) { image ->
            capturing = false
            if (resumed && !isDestroyed) feedbackImage = image else image?.recycle()
            if (image == null && resumed) android.widget.Toast.makeText(this,
                "Could not capture this screen. Try again.", android.widget.Toast.LENGTH_SHORT).show()
        }
    }
}

/** The file that turns the demo on, made with adb: `touch /sdcard/Android/data/<id>/files/demo-enabled`. */
internal const val DEMO_FILE = "demo-enabled"

/** Every gate at once; below Android 11 other apps with storage access could make the file, so never. */
internal fun demoAllowed(debuggable: Boolean, asked: Boolean, fileHere: Boolean, sdk: Int = android.os.Build.VERSION.SDK_INT): Boolean =
    debuggable && asked && fileHere && sdk >= 30
