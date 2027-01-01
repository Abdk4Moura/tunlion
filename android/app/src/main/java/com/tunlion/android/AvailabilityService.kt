package com.tunlion.android

import android.app.*
import android.content.Intent
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.VpnService
import android.os.IBinder
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import java.net.InetAddress
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import uniffi.tunlion_core.EngineState as NativeEngineState

internal enum class EnginePhase { OFF, STARTING, AVAILABLE, STOPPING, FAILED }
internal object EngineState {
    val phase = MutableStateFlow(EnginePhase.OFF)
    @Volatile var error: String? = null
}

/** Advances each time the platform VPN interface has been built and handed to the core. */
internal object VpnLifecycle {
    val generation = MutableStateFlow(0)
    fun advanced() { generation.update { it + 1 } }
}

/**
 * One foreground service owns the phone's availability, the persistent
 * notification, and the Android VpnService interface. The core decides the
 * VPN's addresses, routes, DNS and exit node; this service only applies that
 * plan to VpnService.Builder and hands the established descriptor to the core.
 */
class AvailabilityService : VpnService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var core: NativeTunlionCore
    private var receiver: Job? = null
    private var vpnEstablished = false
    /** The routes on the interface now: what the core's plan said when it was established. */
    @Volatile private var establishedRoutes: List<uniffi.tunlion_core.VpnPrefix>? = null
    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        core = NativeTunlionCore.get(this)
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel("availability", "Availability", NotificationManager.IMPORTANCE_LOW).apply { setSound(null, null) })
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(1001, notification("Starting Tunlion…"))
        when (intent?.action) {
            "stop" -> {
                EngineState.phase.value = EnginePhase.STOPPING
                scope.launch {
                    try {
                        shutdownEngine()
                        receiver?.cancelAndJoin()
                        EngineState.error = null
                        EngineState.phase.value = EnginePhase.OFF
                        stopForeground(STOP_FOREGROUND_REMOVE)
                        stopSelf()
                    } catch (_: Exception) {
                        EngineState.error = "The native receiver has not confirmed stopping. Try turning it off again."
                        EngineState.phase.value = EnginePhase.FAILED
                    }
                }
                return START_NOT_STICKY
            }
            "reconfigure" -> {
                if (receiver?.isActive == true) {
                    scope.launch {
                        try {
                            establishVpn(replace = true)
                        } catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) {
                            EngineState.error = "The VPN could not apply the new route plan. Turn availability off and on again."
                            getSystemService(NotificationManager::class.java).notify(1001, notification("VPN route change failed. Open Tunlion."))
                        }
                    }
                }
                return START_STICKY
            }
        }
        if (receiver?.isActive == true) return START_STICKY
        receiver = scope.launch {
            try {
                EngineState.phase.value = EnginePhase.STARTING
                EngineState.error = null
                establishVpn(replace = false)
                core.startReceiver()
                EngineState.phase.value = EnginePhase.AVAILABLE
                getSystemService(NotificationManager::class.java).notify(1001, notification("Available for inbox transfers"))
                while (isActive) {
                    check(core.receiverState() == NativeEngineState.RUNNING)
                    // The interface carries the routes the core plans now. An exit
                    // node the core stops allowing (a revoke, its advertisement
                    // withdrawn, its link gone) leaves the plan without default
                    // routes, and the interface drops them on this pass.
                    if (core.vpnPlanNative().routes != establishedRoutes) {
                        try { establishVpn(replace = true) }
                        catch (cancelled: CancellationException) { throw cancelled }
                        catch (_: Exception) {
                            EngineState.error = "The VPN could not apply the new route plan. Turn availability off and on again."
                        }
                    }
                    try { core.publishInbox() }
                    catch (_: java.io.IOException) { /* The adapter exposes the storage error without replacing engine state. */ }
                    // Asks reach the owner while the app is closed: the service's own notifications.
                    try { AskNotifier.poll(this@AvailabilityService, core) }
                    catch (cancelled: CancellationException) { throw cancelled }
                    catch (_: Exception) { }
                    delay(2_000)
                }
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) {
                if (EngineState.error == null) EngineState.error = "The native receiver stopped or could not start. Turn it off to join it before retrying."
                EngineState.phase.value = EnginePhase.FAILED
                getSystemService(NotificationManager::class.java).notify(1001, notification("Tunlion needs attention. Open the app."))
            } finally {
                withContext(NonCancellable) {
                    try {
                        shutdownEngine()
                        if (EngineState.phase.value == EnginePhase.AVAILABLE || EngineState.phase.value == EnginePhase.STARTING)
                            EngineState.phase.value = EnginePhase.OFF
                    }
                    catch (_: Exception) {
                        EngineState.phase.value = EnginePhase.FAILED
                        if (EngineState.error == null)
                            EngineState.error = "The native receiver has not confirmed stopping. Turn availability off again."
                    }
                }
            }
        }
        return START_STICKY
    }

    /** Build the VpnService interface from the core's plan and hand its fd to the core. */
    @Synchronized
    private fun establishVpn(replace: Boolean) {
        val plan = core.vpnPlanNative()
        val builder = Builder()
            .setSession("Tunlion")
            .setMtu(1280)
            .setBlocking(false)
            .setConfigureIntent(
                PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
            )
        for (p in plan.addresses) builder.addAddress(InetAddress.getByName(p.address), p.prefix.toInt())
        for (r in plan.routes) builder.addRoute(InetAddress.getByName(r.address), r.prefix.toInt())
        builder.addDnsServer(InetAddress.getByName(plan.dnsServer))
        for (d in plan.searchDomains) builder.addSearchDomain(d)
        // tunlion's own sockets (links and upstream DNS forwarding) never loop
        // through the tunnel it carries for every other app.
        builder.addDisallowedApplication(packageName)
        val pfd = builder.establish()
            ?: throw IllegalStateException("Android refused to establish the VPN interface (consent missing?)")
        val fd = pfd.detachFd()
        try {
            if (replace) {
                core.replaceVpnTun(fd)
            } else {
                if (vpnEstablished) core.replaceVpnTun(fd) else core.installVpnTun(fd, upstreamDns())
            }
            vpnEstablished = true
            establishedRoutes = plan.routes
            VpnLifecycle.advanced()
        } catch (error: Exception) {
            runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
            throw error
        }
    }

    /** The phone's current underlying DNS resolvers (platform fact, not policy). */
    private fun upstreamDns(): List<String> {
        val cm = getSystemService(ConnectivityManager::class.java) ?: return emptyList()
        // Pick a network that is not our VPN: after Builder.establish() the
        // active network is the VPN itself, whose DNS server is our responder.
        val candidates = buildList {
            cm.activeNetwork?.let(::add)
            addAll(cm.allNetworks.toList())
        }
        val network = candidates.firstOrNull { net ->
            cm.getNetworkCapabilities(net)?.let { cap ->
                cap.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                    !cap.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
            } == true
        } ?: return emptyList()
        return (cm.getLinkProperties(network)?.dnsServers ?: emptyList())
            .mapNotNull { it.hostAddress }
            .distinct()
    }

    private fun shutdownEngine() {
        core.stopReceiver()
        core.clearVpnTun()
        vpnEstablished = false
        establishedRoutes = null
    }

    override fun onRevoke() {
        // The system tore our VPN down (another VPN took over, or the person
        // revoked it in settings). Join the engine and stop, never leave a
        // receiver claiming a VPN that is gone.
        EngineState.phase.value = EnginePhase.STOPPING
        AvailabilityChoice.set(this, false)
        scope.launch {
            try { shutdownEngine() } catch (_: Exception) { EngineState.error = "The native receiver has not confirmed stopping." }
            EngineState.error = null
            EngineState.phase.value = EnginePhase.OFF
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
        super.onRevoke()
    }

    private fun notification(message: String): Notification {
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, AvailabilityService::class.java).setAction("stop"), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, "availability").setSmallIcon(R.drawable.ic_tunlion)
            .setContentTitle("Tunlion").setContentText(message).setContentIntent(open).setOngoing(true)
            .addAction(0, "Turn off", stop).setOnlyAlertOnce(true).build()
    }

    override fun onDestroy() {
        scope.cancel()
        // The receiver's finally block joins the native engine. Destruction itself is not an acknowledgment.
        super.onDestroy()
    }
}
