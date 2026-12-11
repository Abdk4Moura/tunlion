package com.tunlion.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.*
import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.withTransform
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.*
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.launch
import kotlinx.coroutines.delay
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
fun TunlionTheme(content: @Composable () -> Unit) = TlTheme(content)

@Composable
private fun LegacyTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val scheme = if (dark) darkColorScheme(
        primary = Color(0xFFE36927), onPrimary = Color(0xFF141412),
        background = Color(0xFF141412), onBackground = Color(0xFFF2EFE6),
        surface = Color(0xFF1D1C1A), onSurface = Color(0xFFF2EFE6),
        surfaceVariant = Color(0xFF26251F), onSurfaceVariant = Color(0xFFA29E94),
        outline = Color(0xFF33312D), error = Color(0xFFF58A8B),
    ) else lightColorScheme(
        primary = Color(0xFFD55C13), onPrimary = Color.White,
        background = Color(0xFFF7F6F2), onBackground = Color(0xFF1D1C1A),
        surface = Color.White, onSurface = Color(0xFF1D1C1A),
        surfaceVariant = Color(0xFFEFEDE6), onSurfaceVariant = Color(0xFF5D5A53),
        outline = Color(0xFFDEDAD0), error = Color(0xFFAF3B43),
    )
    MaterialTheme(colorScheme = scheme, content = content)
}

private enum class Screen { HOME, PAIR, FILES, SETTINGS, DEVICE, SEND, SETUP, RECOVERY, CONSENT, CONNECT, INVITE, OWNER_KEY, WHOSE }

@OptIn(ExperimentalSharedTransitionApi::class)
@Composable
fun TunlionApp(core: TunlionCore, feedbackEnabled: Boolean,
    onFeedbackEnabled: (Boolean) -> Unit, onFeedback: () -> Unit, onSensitiveScreen: (Boolean) -> Unit,
    /**
     * Bytes of an invitation file already in hand (the join screen starts from them instead of the
     * picker). No caller passes it yet: opening an invitation file with tunlion is not wired up.
     */
    openedInvitation: ByteArray? = null,
    /** Debug demo only: open one screen with sample data for design review (MainActivity passes it only in demo mode). */
    demoScreen: String? = null) {
    val navigation = rememberNavController()
    val currentEntry by navigation.currentBackStackEntryAsState()
    var status by remember { mutableStateOf(core.status()) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf<String?>(null) }
    var selectedDevice by rememberSaveable { mutableStateOf<CoreDevice?>(null) }
    var recoveryWords by remember { mutableStateOf<String?>(null) }
    var loadFailed by remember { mutableStateOf(false) }
    var removalOutcome by remember { mutableStateOf<CoreRemovalNotice?>(null) }
    var capabilityOutcome by remember { mutableStateOf<CoreCapabilityNotice?>(null) }
    // The core's consent question after an own-device join, and the person's answer.
    var ownerQuestion by rememberSaveable { mutableStateOf<String?>(null) }
    // The join the question belongs to: the answer counts only for it.
    var ownerJoin by rememberSaveable { mutableStateOf<String?>(null) }
    var consentOutcome by rememberSaveable { mutableStateOf<ConsentOutcome?>(null) }
    var showActions by rememberSaveable { mutableStateOf(false) }
    // A code or key join as one of the owner's devices, waiting on the owner's approval.
    var joinWaiting by rememberSaveable { mutableStateOf(false) }
    // The core's waiting state for that ask (the number, the short key, the line), polled.
    var approval by remember { mutableStateOf<CoreJoinApproval?>(null) }
    // A join that finished with no question: the joined state, then Home.
    var joinedDone by rememberSaveable { mutableStateOf(false) }
    var joinedAs by rememberSaveable { mutableStateOf<JoinAs?>(null) }
    var inviteKind by rememberSaveable { mutableStateOf(CoreInviteKind.OWN_DEVICE) }
    var inviteLength by rememberSaveable { mutableStateOf<Long?>(null) }
    // This phone's security chip as an owner key: the core's word (a live owner credential in this
    // phone's mesh store is READY). Null until the core answers, so nothing is claimed before it does.
    var ownerKey by remember { mutableStateOf<CoreOwnerKeyState?>(null) }
    LaunchedEffect(status.statusLoaded, status.identityLoaded, status.fingerprint, status.membership, status.devices.size) {
        if (status.statusLoaded) ownerKey = try { core.ownerKey() }
            catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { CoreOwnerKeyState.UNAVAILABLE }
    }
    val role = phoneRole(status, ownerKey)
    // While an ask to be one of the owner's devices waits, read where it stands every few seconds
    // (local). Approved goes to the joined state; any other end stays on the card with its line.
    // An ask still waiting from before (the app was closed or left the card): pick it up again.
    LaunchedEffect(core) {
        val waiting = try { core.joinApproval() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
        if (waiting?.state == CoreApprovalState.WAITING) { approval = waiting; joinWaiting = true }
    }
    LaunchedEffect(joinWaiting) {
        while (joinWaiting) {
            delay(3_000)
            val now = try { core.joinApproval() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
            if (now != null) approval = now
            if (now?.state == CoreApprovalState.APPROVED) {
                joinWaiting = false; approval = null; joinedAs = JoinAs.OWN_DEVICE; joinedDone = true
                // The moment the person was waiting for: show it wherever they are.
                navigation.navigate(Screen.PAIR.name) { launchSingleTop = true }
                try { status = core.refresh() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { }
            }
            if (now != null && now.state != CoreApprovalState.WAITING) break
        }
    }
    LaunchedEffect(demoScreen) {
        when (demoScreen) {
            "consent" -> core.demoConsentQuestion?.let { sample ->
                ownerQuestion = sample
                ownerJoin = "00".repeat(32)
                navigation.navigate(Screen.CONSENT.name)
            }
            "send-code" -> navigation.navigate(Screen.SEND.name)
            "setup" -> navigation.navigate(Screen.SETUP.name)
            "files" -> navigation.navigate(Screen.FILES.name)
            "connect" -> navigation.navigate(Screen.CONNECT.name)
            "join" -> navigation.navigate(Screen.PAIR.name)
            "joined" -> { joinedAs = JoinAs.OWN_DEVICE; joinedDone = true; navigation.navigate(Screen.PAIR.name) }
            "invite" -> { inviteKind = CoreInviteKind.OWN_DEVICE; navigation.navigate(Screen.INVITE.name) }
            "whose" -> navigation.navigate(Screen.WHOSE.name)
            "settings" -> navigation.navigate(Screen.SETTINGS.name)
            "owner-key" -> navigation.navigate(Screen.OWNER_KEY.name)
        }
    }
    val scope = rememberCoroutineScope()
    val colors = MaterialTheme.colorScheme
    val context = androidx.compose.ui.platform.LocalContext.current
    var notificationsEnabled by remember { mutableStateOf(androidx.core.app.NotificationManagerCompat.from(context).areNotificationsEnabled()) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val enginePhase by EngineState.phase.collectAsState()
    var operation by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
    val notificationPermission = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        notificationsEnabled = granted
        if (!granted) notice = "Notifications are off. Foreground work can still run, but Android 13+ shows its notice in Task Manager rather than the notification drawer."
    }
    fun requestNotifications() {
        if (android.os.Build.VERSION.SDK_INT >= 33 && androidx.core.content.ContextCompat.checkSelfPermission(context,
                android.Manifest.permission.POST_NOTIFICATIONS) != android.content.pm.PackageManager.PERMISSION_GRANTED)
            notificationPermission.launch(android.Manifest.permission.POST_NOTIFICATIONS)
    }
    LaunchedEffect(currentEntry?.id) {
        notice = null
        CurrentScreen.name = currentEntry?.destination?.route ?: "HOME"
    }
    // A join's owner question left unanswered (closed, or failed after the join) is asked again.
    LaunchedEffect(core) {
        val pending = try { core.pendingOwnerConsent() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
        if (pending != null && ownerQuestion == null) {
            ownerQuestion = pending.question
            ownerJoin = pending.devicePub
            consentOutcome = null
            navigation.navigate(Screen.CONSENT.name) { launchSingleTop = true }
        }
    }

    fun navigate(to: Screen) {
        if (to == Screen.HOME) {
            navigation.popBackStack(Screen.HOME.name, inclusive = false)
        } else {
            navigation.navigate(to.name) { launchSingleTop = true }
        }
        notice = null
    }
    // Ask my phone: the core's asks, fetched again only when its generation moves.
    var asks by remember { mutableStateOf<CoreOwnerAsks?>(null) }
    var askGeneration by remember { mutableStateOf(-1L) }
    var askRefetch by remember { mutableStateOf(0) }
    suspend fun pollAsks(force: Boolean = false) {
        val generation = core.ownerAskGeneration()
        if (!force && generation == askGeneration && asks != null) return
        val next = core.ownerAsks(utcOffsetMinutes()) ?: return
        askGeneration = next.generation
        if (next != asks) asks = next
        AskNotifier.markShown(core, next, AskNotifier.sync(context, next.notices))
    }
    LaunchedEffect(askRefetch) { if (askRefetch > 0) try { pollAsks(force = true) } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { } }
    LaunchedEffect(core, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                notificationsEnabled = androidx.core.app.NotificationManagerCompat.from(context).areNotificationsEnabled()
                // An unchanged snapshot keeps the same objects, so nothing on the page recomposes.
                if (!busy) try { core.refresh().let { next -> if (next != status) status = next }; loadFailed = false; pollAsks() }
                catch (cancelled: CancellationException) { throw cancelled }
                catch (error: Exception) {
                    loadFailed = true
                    notice = "Could not read Tunlion's state. Your identity has not been changed."
                }
                delay(2_000)
            }
        }
    }
    val activity = androidx.compose.ui.platform.LocalContext.current as? android.app.Activity
    fun perform(action: suspend () -> CoreResult, success: () -> Unit = {}) {
        if (busy) return
        busy = true
        notice = null
        operation = scope.launch {
            try {
                when (val result = action()) {
                    CoreResult.Success -> { status = core.refresh(); success() }
                    is CoreResult.Failure -> { status = core.refresh(); notice = result.message }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                notice = "That action could not finish. Your existing devices have not been changed."
            } finally { busy = false }
        }
    }

    // A join that may carry the core's owner question. The question comes
    // first: nothing else is shown until the person answers it.
    fun performJoin(joinAs: JoinAs? = null, join: suspend () -> CoreJoinOutcome) {
        if (busy) return
        busy = true
        notice = null
        operation = scope.launch {
            try {
                val outcome = join()
                // Navigation and screen state change on the main thread whatever thread the core
                // call came back on.
                withContext(Dispatchers.Main.immediate) { when (val result = outcome) {
                    is CoreJoinOutcome.Joined -> {
                        // The question first: a failing refresh must not lose it.
                        val question = result.ownerConsent
                        if (question != null) {
                            ownerQuestion = question
                            ownerJoin = result.devicePub
                            consentOutcome = null
                            navigate(Screen.CONSENT)
                        }
                        try { status = core.refresh() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { }
                        if (question == null) { joinedAs = joinAs; joinedDone = true }
                    }
                    is CoreJoinOutcome.AwaitingApproval -> {
                        approval = result.approval
                        joinedAs = joinAs
                        joinWaiting = true
                        try { status = core.refresh() } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { }
                    }
                    is CoreJoinOutcome.Failed -> { status = core.refresh(); notice = result.failure.message }
                } }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                notice = "That action could not finish. Your existing devices have not been changed."
            } finally { busy = false }
        }
    }

    // Only the Yes button sends yes. A failed answer keeps the question.
    fun answerOwner(yes: Boolean) {
        val join = ownerJoin
        if (busy || ownerQuestion == null || join == null) return
        busy = true
        scope.launch {
            consentOutcome = try {
                when (val answer = core.answerOwner(join, yes)) {
                    is CoreOwnerAnswer.Answered -> consentOutcomeOf(answer.outcome)
                    is CoreOwnerAnswer.Failed -> ConsentOutcome.FAILED
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) { ConsentOutcome.FAILED }
            finally { busy = false }
            if (consentOutcome != ConsentOutcome.FAILED) { ownerQuestion = null; ownerJoin = null }
        }
    }

    // Leaving an unanswered question answers No (the default). After an
    // answer, Back goes home rather than to the join screen.
    fun leaveConsent() {
        if (busy) return
        if (ownerQuestion != null && ownerJoin != null) answerOwner(false) else {
            ownerQuestion = null
            ownerJoin = null
            consentOutcome = null
            navigate(Screen.HOME)
        }
    }

    // The main menu's entries this phone can do, in its order and words
    // (cli/src/first_screen.rs `first_screen_actions`).
    fun homeActions(): List<HomeAction> {
        fun go(to: Screen) = { showActions = false; navigate(to) }
        val identity = status.identityLoaded
        return buildList {
            if (identity) add(HomeAction("Send something", SendIcon) { showActions = false; selectedDevice = null; navigate(Screen.SEND) })
            add(HomeAction("Receive something", Icons.Outlined.Download, go(Screen.FILES)))
            add(HomeAction("Connect a device or share access", Icons.Outlined.AddLink, go(Screen.CONNECT)))
            if (!identity || status.identityState == CoreIdentityState.JOINED)
                add(HomeAction("I have a code or an invitation", Icons.Outlined.QrCode, go(Screen.PAIR)))
            add(HomeAction("Change settings", Icons.Outlined.Settings, go(Screen.SETTINGS)))
            if (identity) add(HomeAction("Show this phone's identity", Icons.Outlined.Badge, go(Screen.SETTINGS)))
        }
    }

    // A typed write. The screen shows the core's receipt, or the core's refusal
    // text; a refusal never reaches `removalNotice`/`capabilityNotice` as success.
    fun performRemoval(action: suspend () -> CoreRemovalResult) {
        if (busy) return
        busy = true
        notice = null
        operation = scope.launch {
            try {
                when (val result = action()) {
                    is CoreRemovalResult.Removed -> {
                        removalOutcome = removalNotice(result.receipt)
                        capabilityOutcome = null
                        status = core.refresh()
                    }
                    is CoreRemovalResult.Failed -> { notice = result.failure.message; status = core.refresh() }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                notice = "That removal could not finish. The core did not report a change."
            } finally { busy = false }
        }
    }

    fun performCapability(intent: CoreCapabilityIntent, deviceName: String, action: suspend () -> CoreCapabilityResult) {
        if (busy) return
        busy = true
        notice = null
        operation = scope.launch {
            try {
                when (val result = action()) {
                    is CoreCapabilityResult.Edited -> {
                        capabilityOutcome = capabilityNotice(deviceName, intent, result.receipt)
                        removalOutcome = null
                        status = core.refresh()
                    }
                    is CoreCapabilityResult.Failed -> { notice = result.failure.message; status = core.refresh() }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                notice = "That capability change could not finish. The core did not report success."
            } finally { busy = false }
        }
    }

    // NavHost owns gesture progress, cancellation, state restoration and the
    // actual back stack. Animate the whole destination, including its header.
    // Motion: a short fade and drift for every page, and the device row
    // growing into the device page (shared bounds, a damped spring).
    SharedTransitionLayout {
    CompositionLocalProvider(LocalShared provides this) {
    NavHost(navigation, startDestination = Screen.HOME.name, modifier = Modifier.fillMaxSize().background(colors.background),
        enterTransition = { fadeIn(tween(220, delayMillis = 60)) + slideInHorizontally(spring(stiffness = Spring.StiffnessMediumLow)) { it / 8 } },
        exitTransition = { fadeOut(tween(140)) + slideOutHorizontally(tween(220)) { -it / 16 } },
        popEnterTransition = { fadeIn(tween(220, delayMillis = 60)) + slideInHorizontally(spring(stiffness = Spring.StiffnessMediumLow)) { -it / 16 } },
        popExitTransition = { fadeOut(tween(140)) + slideOutHorizontally(tween(220)) { it / 8 } }) {
    Screen.entries.forEach { destination ->
    composable(destination.name) {
    CompositionLocalProvider(LocalNavScope provides this) {
    if (destination == Screen.RECOVERY) {
        // Keep protection and the pending identity until this destination is
        // actually disposed. A cancelled back gesture must not discard either.
        DisposableEffect(Unit) {
            onSensitiveScreen(true)
            activity?.window?.addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            onDispose {
                core.discardIdentity()
                recoveryWords = null
                onSensitiveScreen(false)
                activity?.window?.clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }
    val pageScroll = rememberScrollState()
    Scaffold(containerColor = colors.background, floatingActionButton = {
        // Hidden while asks wait: the cards are what needs the person, and Send never covers them.
        if (destination == Screen.HOME && status.identityLoaded && !asksPending(asks)) {
            val tl = LocalTl.current
            // Extended at the top of the page; a round button once the list scrolls.
            ExtendedFloatingActionButton(onClick = { selectedDevice = null; navigate(Screen.SEND) },
                expanded = pageScroll.value < 24,
                containerColor = tl.ink, contentColor = tl.inv, shape = Radii.card,
                icon = { Icon(SendIcon, null) }, text = { Text("Send", fontWeight = FontWeight.SemiBold) },
                modifier = Modifier.navigationBarsPadding().semantics { contentDescription = "Send files" })
        }
    }, topBar = {
        Column {
        Row(Modifier.fillMaxWidth().windowInsetsPadding(WindowInsets.statusBars)
            .padding(horizontal = 16.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
            if (destination == Screen.HOME) {
                TunlionMark(Modifier.size(25.dp))
                Spacer(Modifier.width(9.dp))
                Text("tunlion", fontSize = 20.sp, fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-.5).sp, modifier = Modifier.weight(1f))
                BarButton(Icons.Outlined.Menu, "Actions") { showActions = true }
            } else {
                BarButton(Icons.Outlined.ArrowBack, "Back", enabled = !busy) {
                    if (destination == Screen.CONSENT) leaveConsent()
                    else if (!busy) { notice = null; navigation.popBackStack() }
                }
                Spacer(Modifier.width(4.dp))
                Text(when (destination) {
                    Screen.PAIR -> ""
                    Screen.FILES -> "Files"
                    Screen.SETTINGS -> "Settings"
                    Screen.DEVICE -> ""
                    Screen.SEND -> "Send a file"
                    Screen.SETUP -> "Set up this phone"
                    Screen.RECOVERY -> "Recovery words"
                    Screen.CONSENT -> ConsentStrings.TITLE
                    Screen.CONNECT, Screen.INVITE, Screen.WHOSE -> ""
                    Screen.OWNER_KEY -> OwnerKeyStrings.TITLE
                    else -> "Tunlion"
                }, style = TlType.heading, color = LocalTl.current.ink)
            }
        }
        HorizontalDivider(color = LocalTl.current.rule)
        }
    }) { padding ->
        Column(Modifier.fillMaxSize().padding(padding)) {
            AnimatedVisibility(notice != null, enter = expandVertically() + fadeIn(), exit = shrinkVertically() + fadeOut()) {
                NoticeBand(notice.orEmpty()) { notice = null }
            }
            if (busy && operation?.isActive == true) QuietLink("Cancel action") {
                operation?.cancel()
                notice = "Cancelled."
            }
                Column(Modifier.fillMaxWidth().weight(1f).verticalScroll(pageScroll)
                    .padding(horizontal = 16.dp).padding(top = 16.dp, bottom = 32.dp).navigationBarsPadding()
                    .padding(bottom = if (destination == Screen.HOME) 120.dp else 0.dp),
                    verticalArrangement = Arrangement.spacedBy(if (destination == Screen.HOME) 16.dp else 24.dp)) {
                    when (destination) {
                        Screen.HOME -> {
                            if (!status.statusLoaded) {
                                if (loadFailed) {
                                    SecondaryText("Your identity could not be opened. You can retry without replacing it.")
                                    PrimaryButton("Try again", busy) {
                                        scope.launch {
                                            busy = true
                                            try { status = core.refresh(); loadFailed = false; notice = null }
                                            catch (_: Exception) { notice = "Could not open the identity. Nothing was changed." }
                                            finally { busy = false }
                                        }
                                    }
                                } else if (delayedBusy(true)) {
                                    Row(verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                        CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                                        SecondaryText("Opening this phone…")
                                    }
                                }
                            } else if (!status.identityLoaded) {
                                WelcomeScreen(onJoin = { navigate(Screen.PAIR) }, onSetup = { navigate(Screen.SETUP) })
                            } else {
                            StatusHero(status, enginePhase, busy, onChange = { turnOn ->
                                if (turnOn) requestNotifications()
                                perform({ if (turnOn) core.start() else core.stop() })
                            })
                            // An ask to be one of the owner's devices, still waiting: one row back to its card.
                            approval?.takeIf { joinWaiting && it.state == CoreApprovalState.WAITING }?.let { waiting ->
                                Column(Modifier.fillMaxWidth().panel()) {
                                    IntentRow(Icons.Outlined.HourglassTop, JoinStrings.WAITING_TITLE,
                                        JoinStrings.homeWaiting(waiting.number), onClick = { navigate(Screen.PAIR) })
                                }
                            }
                            status.engineError?.let { SecondaryText(it) }
                            if (enginePhase == EnginePhase.FAILED) {
                                OutlinedButton(onClick = { perform({ core.stop() }) }, enabled = !busy) { Text("Confirm receiver is off") }
                            }
                            homeRoleLine(role, ownerKey)?.let { SecondaryText(it) }
                            AskSection(core, asks, onChanged = { askRefetch++ })
                            if (status.devices.isEmpty()) NoDevices(onConnect = { navigate(Screen.CONNECT) })
                            else DevicesPanel(status.devices, remember {
                                { device: CoreDevice ->
                                    selectedDevice = device
                                    removalOutcome = null
                                    capabilityOutcome = null
                                    navigate(Screen.DEVICE)
                                }
                            })
                            Column(Modifier.fillMaxWidth().soft().padding(horizontal = 16.dp)) {
                                ActionRow(Icons.Outlined.FolderOpen, "Files", "Send a file or receive with a code") { navigate(Screen.FILES) }
                            }
                            }
                        }
                        Screen.PAIR, Screen.CONNECT -> if (joinedDone) JoinedState(joinedAs) { joinedDone = false; joinedAs = null; navigate(Screen.HOME) }
                        else JoinScreen(core, busy, status.enrollmentSupported, status.enrollmentReason, status.codeEnrollmentSupported,
                            status.deviceName, openedInvitation, waitingForApproval = joinWaiting, approval = approval,
                            available = enginePhase == EnginePhase.AVAILABLE,
                            onMakeAvailable = { requestNotifications(); perform({ core.start() }) },
                            connectTail = if (destination != Screen.CONNECT) null else { pickFile ->
                                ConnectTail(incomingOffer(role, ownerKey, core.canInvite), busy, status.enrollmentSupported, pickFile,
                                    onShowCode = { navigate(Screen.WHOSE) },
                                    onUnattended = { inviteKind = CoreInviteKind.JOIN_KEY; inviteLength = null; navigate(Screen.INVITE) },
                                    onSetUpKey = { navigate(Screen.OWNER_KEY) },
                                    onSetUpPhone = { navigate(Screen.SETUP) })
                            }, onJoinCode = { code, name, joinAs ->
                                requestNotifications()
                                performJoin(joinAs) {
                                    when (val result = core.joinCode(code, true)) {
                                        is CoreResult.Failure -> CoreJoinOutcome.Failed(result)
                                        else -> CoreJoinOutcome.Joined(ownerConsent = null, devicePub = "")
                                    }
                                }
                            }, onJoinKey = { token, name, joinAs ->
                                requestNotifications()
                                performJoin(joinAs) { core.joinWithKey(token, name, joinAs) }
                            }, onJoinInvitation = { bytes, name ->
                                requestNotifications()
                                // The exact array the core previewed. Never re-read or rebuilt.
                                performJoin { core.joinInvitation(bytes, name) }
                            }, onReceiveFile = { code ->
                                requestNotifications()
                                perform({ core.receiveCode(code) }) { navigate(Screen.FILES) }
                            }, onWaitingDone = {
                                // Leaving the card keeps the ask and its polling; only an ended ask is cleared.
                                if (approval?.state != null && approval?.state != CoreApprovalState.WAITING) { joinWaiting = false; approval = null }
                                navigate(Screen.HOME)
                            })
                        Screen.SETUP -> SetupIntro(busy, onCreate = {
                            if (!busy) scope.launch {
                                busy = true
                                try {
                                    recoveryWords = core.prepareIdentity()
                                    navigate(Screen.RECOVERY)
                                } catch (error: Exception) {
                                    core.discardIdentity()
                                    notice = "Could not prepare an identity. Nothing has been saved."
                                } finally { busy = false }
                            }
                        }, onHaveCode = { navigate(Screen.PAIR) })
                        Screen.RECOVERY -> {
                            val phrase = recoveryWords
                            if (phrase == null) {
                                SecondaryText("Setup was interrupted. No identity has been saved.")
                                PrimaryButton("Start again", onClick = { navigate(Screen.SETUP) })
                            } else RecoveryScreen(phrase, busy) {
                                perform({ core.confirmIdentity(phrase) }) { navigate(Screen.HOME) }
                            }
                        }
                        Screen.CONSENT -> {
                            // Back answers No; while an answer is under way it is held, so the
                            // screen never leaves before the core's result is shown.
                            BackHandler(enabled = true) { if (!busy) leaveConsent() }
                            OwnerConsentScreen(ownerQuestion.takeIf { ownerJoin != null }, consentOutcome, busy,
                                onAnswer = { yes -> answerOwner(yes) },
                                onDone = { consentOutcome = null; navigate(Screen.HOME) })
                        }
                        Screen.WHOSE -> WhoseScreen(
                            onMine = { inviteKind = CoreInviteKind.OWN_DEVICE; inviteLength = null; navigate(Screen.INVITE) },
                            onTheirs = { secs -> inviteKind = CoreInviteKind.PERSON; inviteLength = secs; navigate(Screen.INVITE) })
                        Screen.INVITE -> InviteScreen(core, inviteKind, inviteLength, onDone = { navigate(Screen.HOME) })
                        Screen.FILES -> FilesScreen(status, busy, onReceive = { code -> requestNotifications(); perform({ core.receiveCode(code) }) },
                            onMakeCode = { selectedDevice = null; navigate(Screen.SEND) },
                            onConnect = { navigate(Screen.PAIR) }, onPickDevice = { device ->
                                selectedDevice = device; navigate(Screen.SEND)
                            })
                        Screen.DEVICE -> {
                            val device = remember(status.devices, selectedDevice?.id) {
                                selectedDevice?.let { selected -> status.devices.firstOrNull { it.id == selected.id } }
                            }
                            var pendingRemoval by remember { mutableStateOf<CoreRemovalMode?>(null) }
                            removalOutcome?.let { notice ->
                                RemovalOutcome(notice, busy,
                                    onRestore = { name -> performRemoval { core.restoreDevice(name) } },
                                    onDismiss = { removalOutcome = null })
                            }
                            capabilityOutcome?.let { notice ->
                                CapabilityOutcomeCard(notice, busy,
                                    onCutOff = { pendingRemoval = CoreRemovalMode.CUT_OFF },
                                    onDismiss = { capabilityOutcome = null })
                            }
                            if (device != null) DeviceHeader(device)
                            if (device == null) SecondaryText("This device is no longer in the current core snapshot. Return to Devices and refresh.")
                            else DeviceDetails(core, device, busy,
                                onSend = { navigate(Screen.SEND) },
                                onRequestForget = { pendingRemoval = CoreRemovalMode.FORGET },
                                onRequestCutOff = { pendingRemoval = CoreRemovalMode.CUT_OFF },
                                onRevoke = { action ->
                                    performCapability(CoreCapabilityIntent.REVOKE, device.name) {
                                        core.revokeCapability(device.name, action)
                                    }
                                })
                            pendingRemoval?.let { mode ->
                                RemovalConfirmDialog(mode, device?.name ?: selectedDevice?.name.orEmpty(), busy,
                                    onDismiss = { pendingRemoval = null },
                                    onConfirm = {
                                        pendingRemoval = null
                                        when (mode) {
                                            CoreRemovalMode.FORGET -> performRemoval { core.forgetDevice(device?.name ?: selectedDevice?.name.orEmpty()) }
                                            else -> performRemoval { core.cutOffDevice(device?.name ?: selectedDevice?.name.orEmpty()) }
                                        }
                                    })
                            }
                        }
                        Screen.SEND -> SendScreen(selectedDevice, busy) { files, onCode ->
                            requestNotifications()
                            perform({ core.sendFiles(selectedDevice?.id, files, onCode) }) { navigate(Screen.FILES) }
                        }
                        Screen.OWNER_KEY -> OwnerKeyScreen(core, onSensitiveScreen,
                            onChanged = { scope.launch { ownerKey = core.ownerKey() } })
                        Screen.SETTINGS -> {
                            val openNotifications = {
                                context.startActivity(android.content.Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                                    .putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.packageName))
                            }
                            SettingGroup("This phone") {
                                SettingRow("Name", status.deviceName ?: android.os.Build.MODEL)
                                Hairline()
                                SettingRow("Identity", identitySetting(role))
                                Hairline()
                                SettingRow("Notifications", if (notificationsEnabled) "Allowed" else "Off",
                                    detail = if (notificationsEnabled) null else "Files and requests can't reach you while they're off.",
                                    onClick = openNotifications)
                            }
                            LaunchedEffect(Unit) { ownerKey = core.ownerKey() }
                            ownerKey?.takeIf { it != CoreOwnerKeyState.UNAVAILABLE }?.let { key -> SettingGroup(OwnerKeyStrings.GROUP) {
                                SettingRow(OwnerKeyStrings.ROW, ownerKeyValue(key), onClick = { navigate(Screen.OWNER_KEY) })
                            } }
                            if (android.os.Build.VERSION.SDK_INT < 29) ReceiveFolderSetting()
                            if (status.identityState == CoreIdentityState.LOCAL) RecoveryWordsGroup(onSensitiveScreen)
                            SettingGroup("Experimental") {
                                SettingRow("Shake to give feedback", detail = "Select a section and tell us what should change.",
                                    onClick = { onFeedbackEnabled(!feedbackEnabled) }) {
                                    Switch(feedbackEnabled, onFeedbackEnabled, colors = tunlionSwitchColors(),
                                        modifier = Modifier.semantics { contentDescription = "Shake to give feedback" })
                                }
                                Hairline()
                                SettingRow("Give feedback", onClick = onFeedback)
                            }
                            SettingGroup("About") {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    SecondaryText("tunlion for Android, preview\nNo account. Your devices, your permissions.")
                                    SecondaryText("Android can stop tunlion in the background. A transfer that stops isn't resumed: open Files and send it again.")
                                    SecondaryText("Restoring from the recovery phrase isn't available on this phone yet, so don't uninstall tunlion or clear its storage: that would lose this phone's identity.")
                                }
                            }
                        }
                    }
                }
        }
    }
    }
    }
    }
    }
    }
    }
    if (showActions) ActionsSheet(homeActions(), onDismiss = { showActions = false })
    // Block back only while an operation owns the destination. Otherwise the
    // NavHost's predictive handler, or Android's root back-to-home, handles it.
    BackHandler(enabled = busy) { }
}


private fun Modifier.toggleableForRemember(checked: Boolean, enabled: Boolean, onChange: (Boolean) -> Unit) =
    this.then(Modifier.clickable(enabled = enabled, role = Role.Checkbox) { onChange(!checked) }
        .semantics { stateDescription = if (checked) "Remember on" else "Remember off" }.padding(vertical = 8.dp))

@Composable
internal fun RecoveryScreen(phrase: String, busy: Boolean, onConfirm: () -> Unit) {
    val tl = LocalTl.current
    // Two steps: the words, then a check of three of them (spec R-A). Same destination, so
    // FLAG_SECURE and the pending identity stay in force across both.
    var checking by rememberSaveable { mutableStateOf(false) }
    var offering by rememberSaveable { mutableStateOf(false) }
    val context = androidx.compose.ui.platform.LocalContext.current
    if (offering) {
        SealOffer(phrase, busy, onDone = onConfirm)
        return
    }
    if (checking) {
        RecoveryCheck(phrase, busy, onShowAgain = { checking = false },
            // A sealed copy is offered only where a strong biometric can guard it.
            onConfirm = { if (SealedPhrase.available(context)) offering = true else onConfirm() })
        return
    }
    Title("Keep these words\nsomewhere safe.", "They recover your identity. They are shown only during setup and are never included in feedback captures.")
    WordGrid(phrase)
    PrimaryButton(RecoveryStrings.WRITTEN, busy, onClick = { checking = true })
    PrintSheetAction(phrase)
    SecondaryText("Your identity is saved on this phone only after you confirm. Going back discards these words.")
}

@Composable
private fun FilesScreen(status: CoreStatus, busy: Boolean, onReceive: (String) -> Unit, onMakeCode: () -> Unit,
    onConnect: () -> Unit, onPickDevice: (CoreDevice) -> Unit) {
    var receiveExpanded by rememberSaveable { mutableStateOf(false) }
    var code by rememberSaveable { mutableStateOf("") }
    val tl = LocalTl.current
    Text("Send to a device, or with a one-time code anyone can use.", style = TlType.body, color = tl.sub)
    val recipients = status.devices.filter { it.canSendFiles || it.canAttemptSend }
    if (recipients.isEmpty()) {
        Column(Modifier.fillMaxWidth().panel().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            SecondaryText("Connect another device to send your first file.")
            OutlinedButton(onClick = onConnect, shape = Radii.control, border = BorderStroke(1.dp, tl.rule)) { Text("Connect a device", color = tl.ink) }
        }
    } else DeviceGroup("Send to", recipients) { device -> onPickDevice(device) }
    Column(Modifier.fillMaxWidth().panel()) {
        SettingRow("Send with a code", detail = "For a device that isn't yours yet", onClick = if (busy) null else onMakeCode)
        Hairline()
        SettingRow("Receive with a code", detail = "Someone shared a file with you", onClick = { receiveExpanded = !receiveExpanded })
        AnimatedVisibility(receiveExpanded, enter = expandVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeIn(),
            exit = shrinkVertically() + fadeOut()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(code, { code = it }, modifier = Modifier.fillMaxWidth(), singleLine = true,
                    label = { Text("File code") }, shape = Radii.control, enabled = !busy,
                    textStyle = TlType.mono.copy(fontSize = 17.sp))
                PrimaryButton("Receive file", busy, code.isNotBlank()) { onReceive(code.trim()) }
            }
        }
    }
    SecondaryText(if (android.os.Build.VERSION.SDK_INT >= 29) "Received files are saved to Download/Tunlion after verification." else "Choose a receiving folder in Settings. Files remain in the private inbox until a folder is chosen.")
    status.lastSend?.let { report ->
        Eyebrow("LAST SEND RESULT")
        SecondaryText(report.target?.let { "To $it" } ?: "Code transfer")
        report.files.forEach { file ->
            Column {
                Text(file.name, fontWeight = FontWeight.Medium)
                SecondaryText(
                    if (!file.delivered) "Receiver did not acknowledge delivery"
                    else (file.storedName?.let { "Receiver acknowledged delivery · stored as $it" }
                        ?: "Receiver acknowledged delivery"))
            }
        }
        SecondaryText("Only receiver acknowledgments from the completed send appear here. A recorded device grant is not a delivery.")
    }
    if (status.transfers.isNotEmpty()) {
        Eyebrow("RECENT FILES")
        status.transfers.forEach { transfer ->
            Column {
                Text(transfer.name, fontWeight = FontWeight.Medium)
                SecondaryText(if (!transfer.verified) "Not completed" else if (!transfer.incoming) "Sent · verified" else if (transfer.saved) "Received · saved" else "Received · verified · private inbox")
            }
        }
    }
}

@Composable
private fun ReceiveFolderSetting() {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var message by remember { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocumentTree()) { uri ->
        if (uri != null) {
            try {
                context.contentResolver.takePersistableUriPermission(uri,
                    android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION)
                check(androidx.documentfile.provider.DocumentFile.fromTreeUri(context, uri)?.canWrite() == true)
                context.getSharedPreferences("received_files", android.content.Context.MODE_PRIVATE).edit().putString("folder", uri.toString()).apply()
                scope.launch {
                    try { withContext(Dispatchers.IO) { NativeTunlionCore.get(context).publishInbox() }; message = "Receiving folder saved." }
                    catch (_: Exception) { message = "The folder is saved, but an inbox file could not be published yet." }
                }
            } catch (_: Exception) { message = "Choose a folder this app can write to." }
        }
    }
    OutlinedButton(onClick = { picker.launch(null) }) { Text("Choose receiving folder") }
    message?.let { SecondaryText(it) }
}


/** "You can send files to it and receive its files." from the actions the core reports as available. */
internal fun canLine(device: CoreDevice): String {
    val can = device.actions.filter { it.state == CoreAccessState.AVAILABLE }.map {
        when (it.kind) {
            CoreActionKind.SEND -> "send files to it"
            CoreActionKind.RECEIVE_INBOX -> "receive its files"
            CoreActionKind.TERMINAL -> "open a shell on it"
            CoreActionKind.FOLDER -> "open its folders"
        }
    }
    return when (can.size) {
        0 -> "Nothing works with it yet."
        1 -> "You can ${can[0]}."
        else -> "You can " + can.dropLast(1).joinToString(", ") + " and " + can.last() + "."
    }
}

@Composable
private fun DeviceDetails(
    core: TunlionCore,
    device: CoreDevice,
    busy: Boolean,
    onSend: () -> Unit,
    onRequestForget: () -> Unit,
    onRequestCutOff: () -> Unit,
    onRevoke: (CoreActionKind) -> Unit,
) {
    var policyResult by remember(device.name) { mutableStateOf<CoreDevicePolicyResult?>(null) }
    var pendingRevoke by remember(device.name) { mutableStateOf<CoreActionKind?>(null) }
    // Reload after every core call this screen can start (busy falls back to
    // false), so the rows always show the stores as they are now.
    LaunchedEffect(device.name, busy) {
        if (busy) return@LaunchedEffect
        policyResult = try { core.devicePolicy(device.name) }
        catch (cancelled: CancellationException) { throw cancelled }
        catch (_: Exception) { CoreDevicePolicyResult.Failed(CoreResult.Failure(CoreErrorKind.INTERNAL,
            "The native core could not read this device's local policy. Nothing was changed.")) }
    }
    val tl = LocalTl.current
    // One plain line: what works with this device now (only what the core reports as available).
    Text(canLine(device), style = TlType.body, color = tl.sub)
    // Verbs first (the window's device page): what you can do with it now.
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
    if (device.route == "relayed") SecondaryText("On relay, not a direct link. Still end-to-end encrypted.")
    if (device.canSendFiles) PrimaryButton("Send a file", onClick = onSend)
    else if (device.canAttemptSend) {
        SecondaryText("Remote permission and reachability have not been checked. You can attempt a transfer; the receiver may refuse it. This is not an effective permission grant.")
        OutlinedButton(onClick = onSend, shape = Radii.control, border = BorderStroke(1.dp, tl.rule), modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)) { Text("Try sending a file", color = tl.ink) }
    } else SecondaryText("Sending is not available for this device in the current core snapshot. The reason above is the core's own fact, not a client guess.")
    if (device.canOpenShell) SecondaryText("The core reports terminal service as effective. A terminal client is not connected in this build.")
    }
    // How it is doing, its addresses and keys: progressive disclosure, calm by default.
    var facts by remember(device.name) { mutableStateOf<CoreDeviceFacts?>(null) }
    var lastLink by remember(device.name) { mutableStateOf<CoreProbe.Link?>(null) }
    var checking by rememberSaveable(device.name) { mutableStateOf(false) }
    LaunchedEffect(device.name) {
        facts = try { core.deviceFacts(device.name) } catch (cancelled: CancellationException) { throw cancelled } catch (_: Exception) { null }
    }
    if (core.canProbe && device.online == true) {
        OutlinedButton(onClick = { checking = true }, shape = Radii.control, border = BorderStroke(1.dp, tl.rule),
            modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
            Icon(Icons.Outlined.NetworkCheck, null, tint = tl.ink, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
            Text("Check connection", color = tl.ink)
        }
    }
    GlancePanel(device, facts, lastLink)
    facts?.let { AddressesPanel(it) }
    if (checking) ReachSheet(core, device, onLink = { lastLink = it }, onDismiss = { checking = false })
    // Everything technical sits behind Details, folded by default (the window's "Details" row).
    var detailsOpen by rememberSaveable(device.name) { mutableStateOf(false) }
    Column(Modifier.fillMaxWidth().panel()) {
    Row(Modifier.fillMaxWidth().clickable { detailsOpen = !detailsOpen }.padding(horizontal = 16.dp, vertical = 14.dp)
        .semantics { stateDescription = if (detailsOpen) "shown" else "hidden" },
        verticalAlignment = Alignment.CenterVertically) {
        Text("Details", style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink, modifier = Modifier.weight(1f))
        val turn by animateFloatAsState(if (detailsOpen) 180f else 0f, spring(stiffness = Spring.StiffnessMediumLow), label = "details")
        Icon(Icons.Outlined.ExpandMore, null, tint = tl.sub, modifier = Modifier.graphicsLayer { rotationZ = turn })
    }
    AnimatedVisibility(detailsOpen, enter = expandVertically(spring(stiffness = Spring.StiffnessMediumLow)) + fadeIn(),
        exit = shrinkVertically() + fadeOut()) {
    Column(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
    SecondaryText(when (device.online) { true -> "Online"; false -> "Offline"; null -> "Availability unknown" })
    DetailRow("Relationship", relationshipLabel(device.relationship))
    device.expiry?.let { DetailRow("Expiry recorded by core", it) }
    if (device.revoked) SecondaryText("Revoked on this receiver. This does not acknowledge remote removal or termination of every active session.")
    Eyebrow("ACCESS FACTS")
    SecondaryText(device.plainLine)
    SecondaryText("A stored relationship or recorded grant is not proof that an action currently works. This snapshot does not probe the remote device.")
    when (val result = policyResult) {
        null -> SecondaryText("Reading this device's local policy from the shared core…")
        is CoreDevicePolicyResult.Failed -> {
            Eyebrow("CORE COULD NOT READ THE POLICY")
            Text(result.failure.message, color = MaterialTheme.colorScheme.error)
        }
        is CoreDevicePolicyResult.Loaded -> {
            val policy = result.policy
            DetailRow("Admitted", enrollmentSummary(policy.enrollment))
            if (policy.enrollment.ceiling.isNotEmpty())
                SecondaryText("The admission ceiling bounds every action below. It is not a claim that the device is reachable now.")
            DetailRow("Local policy delivery", deliverySummary(policy.delivery))
            policy.deviceKey?.let { DetailRow("Device key", it) }
            policy.expires?.let { DetailRow("Core policy expiry", instantText(it)) }
            val actions = policy.actions
            actionGroup("EFFECTIVE", actions.filter { isEffective(it.state) }, emptyNote = EFFECTIVE_GROUP_NOTE)
            actionGroup("PENDING", actions.filter { it.state == CoreAccessState.PENDING }, groupNote = PENDING_GROUP_NOTE)
            actionGroup("BLOCKED", actions.filter { it.state == CoreAccessState.BLOCKED })
            actionGroup("UNKNOWN", actions.filter { it.state == CoreAccessState.UNKNOWN })
            actionGroup("UNAVAILABLE", actions.filter { it.state == CoreAccessState.UNSUPPORTED })
            SecondaryText("Only actions reported by the shared core appear here, with the stored fact each one comes from. Pending is a local record, not confirmed access.")
            Eyebrow("REVOKE A CAPABILITY")
            SecondaryText("Revoking one capability records a single deny on this phone. If the access comes from the invitation ceiling, the core refuses and this screen says so instead of reporting success.")
            val revocable = actions.filter { it.source != CorePolicySource.PROFILE }
            if (revocable.isEmpty()) SecondaryText("This build's profile serves none of these actions, so there is no capability to revoke here.")
            revocable.forEach { action ->
                Row(Modifier.fillMaxWidth().testTag("revoke-${action.kind}").padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        // The compact name: the access rows above carry the full action sentence.
                        Text(actionShortLabel(action.kind), fontWeight = FontWeight.Medium)
                        SecondaryText(accessStateChip(action.state) + " · " + policySourceLabel(action.source).lowercase())
                    }
                    OutlinedButton(onClick = { pendingRevoke = action.kind }, enabled = !busy,
                        shape = Radii.control, border = BorderStroke(1.dp, tl.rule)) { Text("Revoke", color = tl.ink) }
                }
            }
        }
    }
    SecondaryText("Cutting a device off keeps its record on this phone and marks it revoked; the device is refused when it next checks in. Forget removes the record and writes a key block that refuses the old device key. Neither contacts the device, so nothing here claims a remote change or an ended session.")
    SecondaryText("Pending deliveries, offline peers and active sessions cannot be resolved from this snapshot. A removal is not acknowledged by the device, and an existing session is not shown as ended.")
    }
    }
    }
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
    OutlinedButton(onClick = onRequestCutOff, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = Radii.control, border = BorderStroke(1.dp, tl.rule)) { Text("Cut this device off", color = tl.bad) }
    OutlinedButton(onClick = onRequestForget, enabled = !busy, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
        shape = Radii.control, border = BorderStroke(1.dp, tl.rule)) { Text("Forget this device", color = tl.bad) }
    }
    pendingRevoke?.let { kind ->
        AlertDialog(onDismissRequest = { pendingRevoke = null },
            title = { Text("Revoke ${actionShortLabel(kind)}?") },
            text = { Text("This phone records an explicit deny for that capability on ${device.name}. If the access comes from the invitation ceiling, the core refuses and this screen says so instead of reporting success. The device is not contacted.") },
            confirmButton = { TextButton(onClick = { pendingRevoke = null; onRevoke(kind) }) { Text("Revoke") } },
            dismissButton = { TextButton(onClick = { pendingRevoke = null }) { Text("Cancel") } })
    }
}

/** The receipt the core returned, in the core's own terms. Never a success line for a refusal. */
@Composable
private fun RemovalOutcome(notice: CoreRemovalNotice, busy: Boolean, onRestore: (String) -> Unit, onDismiss: () -> Unit) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, Radii.card)
        .padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Eyebrow("RESULT")
        Text(notice.title, fontWeight = FontWeight.SemiBold)
        notice.lines.forEach { SecondaryText(it) }
        notice.forgottenName?.let { name ->
            OutlinedButton(onClick = { onRestore(name) }, enabled = !busy, shape = Radii.control) {
                Text("Lift the key block for $name")
            }
            SecondaryText("A restore lifts this phone's refusal. It does not recreate the record that was removed.")
        }
        TextButton(onClick = onDismiss, enabled = !busy) { Text("Dismiss") }
    }
}

/** One capability edit's outcome. A ceiling refusal offers cut off instead of success. */
@Composable
private fun CapabilityOutcomeCard(notice: CoreCapabilityNotice, busy: Boolean, onCutOff: () -> Unit, onDismiss: () -> Unit) {
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, Radii.card)
        .padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Eyebrow(if (notice.applied) "CAPABILITY RESULT" else "CAPABILITY REFUSED")
        Text(notice.title, fontWeight = FontWeight.SemiBold,
            color = if (notice.applied) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error)
        notice.lines.forEach { SecondaryText(it) }
        if (notice.offerCutOff) {
            OutlinedButton(onClick = onCutOff, enabled = !busy, shape = Radii.control) {
                Text("Cut this device off")
            }
        }
        TextButton(onClick = onDismiss, enabled = !busy) { Text("Dismiss") }
    }
}

@Composable
private fun RemovalConfirmDialog(mode: CoreRemovalMode, name: String, busy: Boolean,
    onDismiss: () -> Unit, onConfirm: () -> Unit) {
    val forget = mode == CoreRemovalMode.FORGET
    AlertDialog(onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(if (forget) "Forget $name?" else "Cut off $name?") },
        text = { Text(if (forget)
            "This phone removes the stored device record and writes a key block that refuses the old device key. The device is not contacted and nothing is removed on it. This cannot be undone from this phone."
            else "This phone keeps the record and marks the device revoked. The device is refused when it next checks in. An active session is not ended by this call.") },
        confirmButton = { TextButton(onClick = onConfirm, enabled = !busy) { Text(if (forget) "Forget" else "Cut off") } },
        dismissButton = { TextButton(onClick = onDismiss, enabled = !busy) { Text("Cancel") } })
}

@Composable
private fun actionGroup(title: String, actions: List<CoreActionPolicy>, emptyNote: String? = null, groupNote: String? = null) {
    if (actions.isEmpty()) { emptyNote?.let { SecondaryText(it) }; return }
    Eyebrow(title)
    actions.forEach { ActionPolicyRow(it) }
    // A group explanation belongs under the rows it explains. The empty-state
    // line above is a different thing and only appears when nothing is listed.
    groupNote?.let { SecondaryText(it) }
}

@Composable
private fun ActionPolicyRow(action: CoreActionPolicy) {
    Column(Modifier.fillMaxWidth().testTag("policy-${action.kind}").padding(vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(actionLabel(action.kind), style = TlType.body.copy(fontWeight = FontWeight.Medium), color = LocalTl.current.ink, modifier = Modifier.weight(1f))
            StateChip(action.state)
        }
        SecondaryText(policySourceLabel(action.source))
        // The core's reason is the authority. Shown verbatim, never re-worded.
        Text(action.reason, style = TlType.small, color = LocalTl.current.sub)
    }
}

/** A state word in the doctor's manner: lowercase-looking, coloured by meaning, no fill (C2). */
@Composable
private fun StateChip(state: CoreAccessState) {
    val tl = LocalTl.current
    val tone = when (state) {
        CoreAccessState.AVAILABLE -> tl.ok
        CoreAccessState.PENDING -> tl.warnText
        CoreAccessState.BLOCKED -> tl.bad
        else -> tl.sub
    }
    Text(accessStateChip(state), color = tone, style = TlType.small.copy(fontWeight = FontWeight.SemiBold),
        modifier = Modifier.border(1.dp, tone.copy(alpha = 0.45f), Radii.badge)
            .padding(horizontal = 6.dp, vertical = 1.dp)
            .semantics { contentDescription = "Access ${accessStateChip(state)}" })
}

@Composable
private fun SendScreen(device: CoreDevice?, busy: Boolean, onSend: (List<android.net.Uri>, (String) -> Unit) -> Unit) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val scope = rememberCoroutineScope()
    var names by remember { mutableStateOf<List<String>>(emptyList()) }
    var selected by remember { mutableStateOf<List<android.net.Uri>>(emptyList()) }
    var sendCode by remember { mutableStateOf<String?>(null) }
    var reading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(busy) { if (!busy) sendCode = null }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
        if (uris.isNotEmpty()) scope.launch {
            selected = uris
            reading = true
            error = null
            try {
                names = withContext(Dispatchers.IO) {
                    uris.map { uri ->
                        context.contentResolver.query(uri, arrayOf(android.provider.OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                            if (cursor.moveToFirst()) cursor.getString(0) else "Selected file"
                        } ?: "Selected file"
                    }
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { error = "Could not read the selected files. Choose them again." }
            finally { reading = false }
        }
    }
    val sendable = device == null || device.canSendFiles || device.canAttemptSend
    Title(if (device == null) "Send with a code" else if (device.canSendFiles) "Send to ${device.name}"
        else if (device.canAttemptSend) "Try sending to ${device.name}" else "Sending unavailable",
        "Choose files with Android's file picker. They stay on this phone until you send them.")
    if (device != null && !device.canSendFiles && device.canAttemptSend) SecondaryText("Remote permission is unknown, not granted. The receiver will decide whether to accept this attempt.")
    if (!sendable) SecondaryText("The current core snapshot does not allow a send attempt to this device. Nothing will be sent.")
    val tl = LocalTl.current
    AnimatedVisibility(sendCode != null, enter = fadeIn() + expandVertically(spring(stiffness = Spring.StiffnessMediumLow)), exit = fadeOut() + shrinkVertically()) {
        val code = sendCode.orEmpty()
        // The code is read out across a room: the one size above display (tokens.slint `code`).
        Column(Modifier.fillMaxWidth().panel().padding(24.dp), verticalArrangement = Arrangement.spacedBy(10.dp),
            horizontalAlignment = Alignment.CenterHorizontally) {
            Eyebrow("Your file code")
            Text(code, style = TlType.mono.copy(fontSize = 32.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 1.sp), color = tl.ink)
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusDot(online = null, pulsing = true, size = 8.dp)
                Text("Enter this code on the receiving device. Waiting for it to connect…", style = TlType.small, color = tl.sub)
            }
        }
    }
    if (names.isNotEmpty()) {
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Eyebrow("Selected files · ${names.size}")
            Column(Modifier.fillMaxWidth().panel().animateContentSize()) {
                names.forEachIndexed { index, name ->
                    if (index > 0) Hairline()
                    Row(Modifier.padding(horizontal = 16.dp, vertical = 12.dp), horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Outlined.InsertDriveFile, null, tint = tl.sub, modifier = Modifier.size(20.dp))
                        Text(name, style = TlType.body, color = tl.ink, modifier = Modifier.weight(1f), maxLines = 1,
                            overflow = androidx.compose.ui.text.style.TextOverflow.Ellipsis)
                    }
                }
            }
        }
    }
    OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }, enabled = !busy && !reading, shape = Radii.control,
        border = BorderStroke(1.dp, tl.rule), modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp)) {
        Text(if (names.isEmpty()) "Choose files" else "Choose different files", color = tl.ink)
    }
    val sendLabel = when {
        !sendable -> "Sending unavailable"
        device == null -> "Make a file code"
        device?.canSendFiles == true -> "Send files"
        else -> "Try sending files"
    }
    PrimaryButton(sendLabel, busy, selected.isNotEmpty() && !reading && sendable) {
        onSend(selected) { sendCode = it }
    }
    error?.let { SecondaryText(it) }
}

@Composable private fun Step(number: String, title: String, detail: String) {
    val tl = LocalTl.current
    Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
        Text(number, style = TlType.mono, color = tl.accText)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.SemiBold), color = tl.ink)
            SecondaryText(detail)
        }
    }
}

@Composable private fun Title(title: String, subtitle: String) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text(title, style = TlType.display, color = tl.ink)
        SecondaryText(subtitle)
    }
}

@Composable internal fun SecondaryText(text: String) {
    Text(text, color = LocalTl.current.sub, fontSize = 14.sp, lineHeight = 20.sp)
}

/** A section label: the desktop's small spaced capitals, drawn from a sentence-case string. */
@Composable private fun Eyebrow(text: String, modifier: Modifier = Modifier) {
    Text(text.uppercase(), modifier.padding(top = 4.dp), style = TlType.label, color = LocalTl.current.sub)
}

@Composable private fun DetailRow(label: String, value: String) {
    val tl = LocalTl.current
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, style = TlType.small, color = tl.sub)
        Text(value, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
    }
}

@Composable private fun ActionRow(icon: ImageVector, title: String, subtitle: String, onClick: () -> Unit) {
    val tl = LocalTl.current
    Row(Modifier.fillMaxWidth().clip(Radii.control).clickable(onClick = onClick).padding(vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
        Icon(icon, null, Modifier.size(22.dp), tint = tl.sub)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = TlType.body.copy(fontWeight = FontWeight.Medium), color = tl.ink)
            Text(subtitle, style = TlType.small, color = tl.sub)
        }
        Icon(Icons.Outlined.ChevronRight, null, tint = tl.sub)
    }
}

private fun Modifier.clipForRow() = this.then(Modifier.background(Color.Transparent, Radii.control))

/** The app's own primary button: ink on paper, the control radius, a soft press. No Material button chrome. */
@Composable internal fun PrimaryButton(text: String, busy: Boolean = false, enabled: Boolean = true, spoken: String? = null,
    onClick: () -> Unit) {
    val tl = LocalTl.current
    val showProgress = delayedBusy(busy)
    val live = enabled && !busy
    val press = remember { androidx.compose.foundation.interaction.MutableInteractionSource() }
    val pressed by press.collectIsPressedAsState()
    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).pressScale(pressed && live).clip(Radii.control)
        .background(if (live || showProgress) tl.ink else tl.soft, Radii.control)
        .clickable(press, androidx.compose.foundation.LocalIndication.current, enabled = live,
            role = androidx.compose.ui.semantics.Role.Button, onClick = onClick)
        .then(if (spoken != null) Modifier.semantics { contentDescription = spoken } else Modifier)
        .padding(horizontal = 18.dp),
        horizontalArrangement = Arrangement.Center, verticalAlignment = Alignment.CenterVertically) {
        if (showProgress) {
            TlSpinner(tl.inv, Modifier.size(16.dp))
            Spacer(Modifier.width(9.dp))
        }
        Text(if (showProgress) "Please wait…" else text, style = TlType.body.copy(fontWeight = FontWeight.SemiBold),
            color = if (live || showProgress) tl.inv else tl.sub)
    }
}

/** A short arc turning: the app's own busy mark (still with animations off). */
@Composable internal fun TlSpinner(color: Color, modifier: Modifier = Modifier) {
    val turn = if (LocalReducedMotion.current) 0f else rememberInfiniteTransition(label = "spin").animateFloat(0f, 360f,
        infiniteRepeatable(tween(900, easing = LinearEasing)), label = "turn").value
    androidx.compose.foundation.Canvas(modifier) {
        drawArc(color, turn, 270f, false, style = androidx.compose.ui.graphics.drawscope.Stroke(2.dp.toPx(),
            cap = androidx.compose.ui.graphics.StrokeCap.Round))
    }
}

@Composable private fun delayedBusy(busy: Boolean): Boolean {
    var show by remember { mutableStateOf(false) }
    LaunchedEffect(busy) {
        show = false
        if (busy) { delay(300); show = true }
    }
    return busy && show
}

@Composable private fun tunlionSwitchColors() = SwitchDefaults.colors(
    checkedTrackColor = MaterialTheme.colorScheme.onBackground,
    checkedThumbColor = MaterialTheme.colorScheme.background,
    uncheckedTrackColor = MaterialTheme.colorScheme.surfaceVariant,
    uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
    uncheckedBorderColor = MaterialTheme.colorScheme.outline,
)

@Composable private fun TunlionMark(modifier: Modifier) {
    val ink = MaterialTheme.colorScheme.onBackground
    val accent = MaterialTheme.colorScheme.primary
    Canvas(modifier) {
        val factor = size.minDimension / 80f
        val arch = Path().apply {
            moveTo(12f, 74f); lineTo(12f, 24f); quadraticTo(12f, 10f, 26f, 10f)
            lineTo(54f, 10f); quadraticTo(68f, 10f, 68f, 24f); lineTo(68f, 74f)
        }
        withTransform({ scale(factor, factor, pivot = androidx.compose.ui.geometry.Offset.Zero) }) {
            drawPath(arch, ink, style = Stroke(width = 10f))
            drawRect(accent, androidx.compose.ui.geometry.Offset(33f, 46f), androidx.compose.ui.geometry.Size(14f, 28f))
        }
    }
}
