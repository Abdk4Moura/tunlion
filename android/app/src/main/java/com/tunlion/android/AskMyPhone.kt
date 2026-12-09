package com.tunlion.android

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.pointerInteropFilter
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.launch

/**
 * Ask my phone, the phone's half (ask-my-phone spec sections 4 and 5, frozen API v1).
 * The core words everything an ask shows: title, sub, detail, warn, caution,
 * question, the outcome lines, the flood row and the notification. The app only
 * lays them out. The only words here are the app's own frame: the Home section
 * label, `Decline`, and `Recent`.
 */
internal object AskStrings {
    const val SECTION = "Waiting on you"
    const val DECLINE = "Decline"
    const val RECENT = "Recent"
    const val CHANNEL_NAME = "Requests"
}

/** Minutes east of UTC right now, for the core's local times (W7). */
internal fun utcOffsetMinutes(nowMillis: Long = System.currentTimeMillis()): Int =
    java.util.TimeZone.getDefault().getOffset(nowMillis) / 60_000

/** Cards to show first: open ones (newest receipt last), then the closed ones with their line. */
internal fun orderedCards(cards: List<CoreOwnerAskCard>): List<CoreOwnerAskCard> =
    cards.filter { it.state == CoreOwnerAskState.OPEN } + cards.filter { it.state != CoreOwnerAskState.OPEN }

/** Whether Home shows the "Waiting on you" section at all: only when something is there. */
internal fun asksVisible(asks: CoreOwnerAsks?): Boolean = asks != null && (asks.cards.isNotEmpty() || asks.floods.isNotEmpty())

/** Open asks or a flood row: Home hides Send so nothing covers them. */
internal fun asksPending(asks: CoreOwnerAsks?): Boolean =
    asks != null && (asks.floods.isNotEmpty() || asks.cards.any { it.state == CoreOwnerAskState.OPEN })

/** The count beside the section label: open asks only. Null hides it. */
internal fun openCount(asks: CoreOwnerAsks?): String? =
    asks?.cards?.count { it.state == CoreOwnerAskState.OPEN }?.takeIf { it > 0 }?.toString()

/** Notification tags to cancel: ours that the core no longer lists. */
internal fun staleTags(postedOnChannel: Collection<String>, wanted: Collection<String>): Set<String> =
    postedOnChannel.toSet() - wanted.toSet()

/**
 * The `Requests` notifications (android spec 9.2): one per asker, replaced by tag
 * and updated quietly; private on the lock screen, where only the public text shows.
 * Called from the app's poll and from the availability service's loop.
 */
internal object AskNotifier {
    const val CHANNEL = "requests"
    private const val ID = 2001
    @Volatile private var serviceGeneration = -1L

    fun channel(context: Context) {
        context.getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, AskStrings.CHANNEL_NAME, NotificationManager.IMPORTANCE_HIGH).apply {
                lockscreenVisibility = android.app.Notification.VISIBILITY_PRIVATE
            })
    }

    /**
     * Post or replace one notification per notice; cancel ours that are gone. Returns the
     * tags actually posted (none when notifications are off), so only those count as shown.
     */
    fun sync(context: Context, notices: List<CoreOwnerAskNotice>): Set<String> {
        val manager = context.getSystemService(NotificationManager::class.java)
        channel(context)
        val ours = try { manager.activeNotifications.filter { it.notification.channelId == CHANNEL && it.tag != null }.map { it.tag } }
            catch (_: Exception) { emptyList() }
        staleTags(ours, notices.map { it.tag }).forEach { manager.cancel(it, ID) }
        if (!androidx.core.app.NotificationManagerCompat.from(context).areNotificationsEnabled()) return emptySet()
        val channelOff = manager.getNotificationChannel(CHANNEL)?.importance == NotificationManager.IMPORTANCE_NONE
        if (channelOff) return emptySet()
        val posted = mutableSetOf<String>()
        val open = PendingIntent.getActivity(context, 7, Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        for (notice in notices) {
            val public = NotificationCompat.Builder(context, CHANNEL).setSmallIcon(R.drawable.ic_tunlion)
                .setContentTitle(notice.publicText).build()
            val n = NotificationCompat.Builder(context, CHANNEL).setSmallIcon(R.drawable.ic_tunlion)
                .setContentTitle(notice.title).setContentText(notice.body)
                .setCategory(NotificationCompat.CATEGORY_REMINDER)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setVisibility(NotificationCompat.VISIBILITY_PRIVATE).setPublicVersion(public)
                .setOnlyAlertOnce(true).setAutoCancel(true).setContentIntent(open).build()
            try { manager.notify(notice.tag, ID, n); posted += notice.tag } catch (_: SecurityException) { }
        }
        return posted
    }

    /** The service's own poll while the app may be closed: fetch only when the generation moved. */
    suspend fun poll(context: Context, core: TunlionCore) {
        val generation = core.ownerAskGeneration()
        if (generation == serviceGeneration) return
        val asks = core.ownerAsks(utcOffsetMinutes()) ?: return
        serviceGeneration = asks.generation
        markShown(core, asks, sync(context, asks.notices))
    }

    /** Only a notification really posted counts as shown (its tag is the asker's key). */
    suspend fun markShown(core: TunlionCore, asks: CoreOwnerAsks, postedTags: Set<String>) {
        shownByNotice(asks.cards, postedTags).forEach { core.markOwnerAskShown(it) }
    }
}

/**
 * One answer from the card. The core answers only a card marked as on screen (spec 12.3),
 * and a tap means this one is, so it is marked first, every time (marking is idempotent).
 */
internal suspend fun answerAsk(core: TunlionCore, askId: String, number: Int, accept: Boolean): CoreOwnerAskAnswer {
    core.markOwnerAskShown(askId)
    return core.answerOwnerAsk(askId, number, accept)
}

/** The open asks whose notification was posted: the core's notice tag is the asker's key. */
internal fun shownByNotice(cards: List<CoreOwnerAskCard>, postedTags: Set<String>): List<String> =
    cards.filter { it.state == CoreOwnerAskState.OPEN && it.askerKey in postedTags }.map { it.askId }

/**
 * Tapjacking guard (D1) while an open ask is on screen: overlay windows from other apps
 * are hidden (API 31+) and touches that pass through or under another window are
 * dropped. Counted, so two cards on screen keep it on until the last one leaves.
 */
internal class AskGuard(private val shield: Shield) {
    interface Shield {
        fun hideOverlays(on: Boolean)
        fun filterObscured(on: Boolean)
    }
    private var holders = 0
    val active: Boolean get() = holders > 0
    @Synchronized fun acquire() { if (holders++ == 0) { shield.hideOverlays(true); shield.filterObscured(true) } }
    @Synchronized fun release() { if (holders > 0 && --holders == 0) { shield.hideOverlays(false); shield.filterObscured(false) } }
}

/** The guard for one activity's window. */
internal fun windowShield(activity: android.app.Activity) = object : AskGuard.Shield {
    override fun hideOverlays(on: Boolean) {
        if (android.os.Build.VERSION.SDK_INT >= 31) activity.window.setHideOverlayWindows(on)
    }
    override fun filterObscured(on: Boolean) { activity.window.decorView.filterTouchesWhenObscured = on }
}

private val guards = java.util.WeakHashMap<android.app.Activity, AskGuard>()
private fun guardFor(activity: android.app.Activity) = synchronized(guards) { guards.getOrPut(activity) { AskGuard(windowShield(activity)) } }

/** A touch that came through or under another app's window, which an ask must not take. */
internal fun obscured(flags: Int): Boolean =
    (flags and android.view.MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0 ||
        (flags and android.view.MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0

/**
 * Home's "Waiting on you" (android spec 3): the open asks as cards, then any
 * flood row, then closed cards with the core's line. Nothing when empty.
 */
@Composable
internal fun AskSection(core: TunlionCore, asks: CoreOwnerAsks?, onChanged: () -> Unit) {
    if (!asksVisible(asks) || asks == null) return
    Column(verticalArrangement = Arrangement.spacedBy(12.dp), modifier = Modifier.testTag("asks")) {
        SectionLabel(AskStrings.SECTION, Modifier.padding(start = 4.dp), trailing = openCount(asks))
        orderedCards(asks.cards).forEach { card -> key(card.askId) { AskCard(core, card, onChanged) } }
        asks.floods.forEach { flood -> key(flood.askerKey) { FloodRow(core, flood, onChanged) } }
    }
}

/**
 * One ask (spec section 4): title, sub, detail, warn, the caution line, then the
 * question with three numbers and Decline. No number is filled: the person reads
 * the asker's screen, not ours. A number opens the chip key's prompt (the core's).
 */
@Composable
internal fun AskCard(core: TunlionCore, card: CoreOwnerAskCard, onChanged: () -> Unit) {
    val tl = LocalTl.current
    val view = LocalView.current
    val scope = rememberCoroutineScope()
    var busy by remember(card.askId) { mutableStateOf(false) }
    var line by remember(card.askId) { mutableStateOf<String?>(null) }
    val open = card.state == CoreOwnerAskState.OPEN
    val activity = androidx.compose.ui.platform.LocalContext.current as? android.app.Activity
    if (open && activity != null) DisposableEffect(card.askId) {
        val guard = guardFor(activity)
        guard.acquire()
        onDispose { guard.release() }
    }
    // Shown means on screen: laid out inside the window with the app resumed, not just composed.
    var onScreen by remember(card.askId) { mutableStateOf(false) }
    val lifecycle = androidx.lifecycle.compose.LocalLifecycleOwner.current.lifecycle
    val resumed by lifecycle.currentStateFlow.collectAsState()
    val seen = open && onScreen && resumed.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)
    LaunchedEffect(card.askId, seen) { if (seen) core.markOwnerAskShown(card.askId) }
    fun answer(number: Int, accept: Boolean) {
        if (busy) return
        busy = true
        line = null
        scope.launch {
            try {
                val result = answerAsk(core, card.askId, number, accept)
                line = result.line.ifEmpty { null }
                if (result.result == CoreOwnerAskResult.ACCEPTED) tick(view, strong = true)
            } finally {
                busy = false
                onChanged()
            }
        }
    }
    Column(Modifier.fillMaxWidth().onGloballyPositioned { onScreen = it.boundsInWindow().height > 0f }
        .soft(Radii.card).padding(horizontal = 18.dp, vertical = 16.dp).testTag("ask-${card.askId}"),
        verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(card.title, style = TlType.heading, color = if (open) tl.ink else tl.sub, modifier = Modifier.semantics { heading() })
        Text(card.sub, style = TlType.small, color = tl.sub)
        if (!open) {
            card.stateLine?.let {
                Text(it, style = TlType.body, color = tl.sub, modifier = Modifier.padding(top = 4.dp)
                    .semantics { liveRegion = LiveRegionMode.Polite })
            }
            return@Column
        }
        card.detail.forEach { Text(it, style = TlType.body, color = tl.ink) }
        card.warn?.let { Text(it, style = TlType.small, color = tl.warnText) }
        Text(card.caution, style = TlType.small.copy(fontWeight = FontWeight.Medium), color = tl.ink,
            modifier = Modifier.padding(top = 6.dp))
        Text(card.question, style = TlType.body, color = tl.ink, modifier = Modifier.padding(top = 8.dp))
        Row(Modifier.fillMaxWidth().padding(top = 4.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            card.choices.forEach { n ->
                OutlinedButton(onClick = { answer(n, true) }, enabled = !busy, shape = Radii.control,
                    border = BorderStroke(1.dp, tl.rule),
                    modifier = Modifier.weight(1f).heightIn(min = 56.dp).dropObscured().testTag("ask-number-$n")
                        .semantics { contentDescription = n.toString() }) {
                    Text(n.toString(), color = tl.ink, fontFamily = FontFamily.Monospace, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
                }
            }
        }
        TextButton(onClick = { answer(0, false) }, enabled = !busy, modifier = Modifier.heightIn(min = 48.dp).dropObscured().testTag("ask-decline")) {
            Text(AskStrings.DECLINE, color = tl.ink, fontWeight = FontWeight.SemiBold)
        }
        line?.let {
            Text(it, style = TlType.body, color = tl.sub, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite })
        }
    }
}

/** Swallows any touch that arrived obscured by another window, before the button sees it. */
@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
private fun Modifier.dropObscured(): Modifier = pointerInteropFilter { event -> obscured(event.flags) }

/**
 * The flood row (spec section 5): the core's line, and the freeze it offers. The
 * freeze is signed with this phone's owner key, so its fingerprint prompt is the
 * confirmation the ellipsis promises.
 */
@Composable
internal fun FloodRow(core: TunlionCore, flood: CoreOwnerAskFlood, onChanged: () -> Unit) {
    val tl = LocalTl.current
    val scope = rememberCoroutineScope()
    var busy by remember(flood.askerKey) { mutableStateOf(false) }
    var line by remember(flood.askerKey) { mutableStateOf<String?>(null) }
    Column(Modifier.fillMaxWidth().panel(Radii.card).padding(horizontal = 18.dp, vertical = 14.dp).testTag("ask-flood"),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(flood.line, style = TlType.body, color = tl.ink)
        OutlinedButton(onClick = {
            if (busy) return@OutlinedButton
            busy = true
            scope.launch {
                try { line = core.ownerFreezeDevice(flood.askerKey) } finally { busy = false; onChanged() }
            }
        }, enabled = !busy, shape = Radii.control, border = BorderStroke(1.dp, tl.bad.copy(alpha = 0.6f)),
            modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
            Text(flood.freezeLabel, color = tl.bad, fontWeight = FontWeight.SemiBold)
        }
        line?.let { Text(it, style = TlType.body, color = tl.sub, modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite }) }
    }
}

/** Settings > Owner keys > Recent (spec section 4): 30 days, local, one row per ask. Hidden when empty. */
@Composable
internal fun AskHistory(core: TunlionCore) {
    val tl = LocalTl.current
    var rows by remember { mutableStateOf<List<CoreOwnerAskHistoryRow>>(emptyList()) }
    LaunchedEffect(Unit) { rows = try { core.ownerAskHistory(utcOffsetMinutes()) } catch (_: Exception) { emptyList() } }
    if (rows.isEmpty()) return
    Column(Modifier.fillMaxWidth().padding(top = 12.dp).testTag("ask-history"), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        SectionLabel(AskStrings.RECENT, Modifier.padding(start = 4.dp, bottom = 2.dp))
        Column(Modifier.fillMaxWidth().panel()) {
            rows.forEachIndexed { index, row ->
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 12.dp)
                    .semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text(row.title, style = TlType.body, color = tl.ink)
                        Text(row.atText, style = TlType.small, color = tl.sub)
                    }
                    Text(row.outcome, style = TlType.small, color = tl.sub, modifier = Modifier.padding(start = 12.dp))
                }
                if (index < rows.lastIndex) androidx.compose.material3.HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = tl.rule)
            }
        }
    }
}
