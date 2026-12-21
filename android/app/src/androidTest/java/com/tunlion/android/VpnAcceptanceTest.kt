package com.tunlion.android

import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import android.util.Base64
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.PrintWriter
import java.net.Socket
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Emulator gate: join the paired CLI host's invitation, turn the VPN on, and
 * keep it running while the gate drives exit-node changes over the control
 * socket and probes the system from a second app context.
 */
@RunWith(AndroidJUnit4::class)
class VpnAcceptanceTest {
    @Test fun vpnJoinsTheMeshAndFollowsCoreExitNodeChoices() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val args = instrumentation.arguments
        val context = instrumentation.targetContext
        val invite = Base64.decode(requireNotNull(args.getString("inviteBase64")), Base64.DEFAULT)
        val server = args.getString("server") ?: "http://10.0.2.2:8188"
        val controlPort = requireNotNull(args.getString("controlPort")).toInt()
        val phoneName = args.getString("phoneName") ?: "test-phone-vpn"
        val root = File(context.filesDir, "tunlion/state").apply { mkdirs() }
        check(!File(root, "access").exists()) { "Run on a fresh app install; never replace an identity" }
        File(root, "config").writeText("server $server\nname $phoneName\n")
        val core = NativeTunlionCore.get(context)
        try {
            val joined = runBlocking { core.joinInvitation(invite, phoneName) }
            assertTrue("joining the CLI host failed: $joined", joined is CoreJoinOutcome.Joined)
            val snapshot = runBlocking { core.refresh() }
            assertTrue("the phone has no identity after joining", snapshot.identityLoaded)
            grantVpnConsent(context)
            assertEquals(CoreResult.Success, runBlocking { core.start() })
            val started = runBlocking { core.refresh() }
            assertTrue("the VPN receiver did not start", started.engineRunning)
            val plan = requireNotNull(runBlocking { core.vpnPlan() }) { "the core returned no VPN plan" }
            assertTrue("the mesh VPN plan must carry the overlay routes", plan.routes.isNotEmpty())
            assertTrue("no exit node choices came from the core", plan.exitNodes.isNotEmpty())

            Socket("10.0.2.2", controlPort).use { socket ->
                socket.soTimeout = 300_000
                val out = PrintWriter(socket.getOutputStream(), true)
                val input = BufferedReader(InputStreamReader(socket.getInputStream()))
                out.println("ready exitNodes=${plan.exitNodes.joinToString(",")} devices=${started.devices.joinToString(",") { it.name }}")
                while (true) {
                    val command = input.readLine() ?: break
                    when {
                        command.startsWith("exit_on:") -> {
                            val name = command.substringAfter("exit_on:")
                            val before = VpnLifecycle.generation.value
                            val result = runBlocking { core.setExitNode(name) }
                            withTimeout(20_000) { VpnLifecycle.generation.first { it > before } }
                            val now = runBlocking { core.refresh() }
                            out.println("exit_on:${result is CoreResult.Success && now.vpnExitNode == name} exitNode=${now.vpnExitNode}")
                        }
                        command == "exit_off" -> {
                            val before = VpnLifecycle.generation.value
                            val result = runBlocking { core.setExitNode(null) }
                            withTimeout(20_000) { VpnLifecycle.generation.first { it > before } }
                            val now = runBlocking { core.refresh() }
                            out.println("exit_off:${result is CoreResult.Success && now.vpnExitNode == null} exitNode=${now.vpnExitNode}")
                        }
                        command == "stop" -> {
                            assertEquals(CoreResult.Success, runBlocking { core.stop() })
                            out.println("stopped")
                            break
                        }
                        command == "ping" -> out.println("pong")
                    }
                }
            }
        } finally {
            runBlocking { runCatching { core.stop() } }
        }
    }

    /** Ask for Android's one-time VPN consent and click the system dialog's confirm button. */
    private fun grantVpnConsent(context: Context) {
        var consent = VpnService.prepare(context) ?: return
        context.startActivity(consent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        val ui = InstrumentationRegistry.getInstrumentation().uiAutomation
        val deadline = SystemClock.uptimeMillis() + 20_000
        while (VpnService.prepare(context) != null) {
            val left = deadline - SystemClock.uptimeMillis()
            check(left > 0) { "the VPN consent dialog was not accepted" }
            val root = ui.rootInActiveWindow
            var button = root?.let(::findConfirm)
            if (button == null) {
                try {
                    ui.executeAndWaitForEvent(
                        { event ->
                            event.eventType == AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED ||
                                event.eventType == AccessibilityEvent.TYPE_WINDOW_CONTENT_CHANGED
                        },
                        { _ -> button = ui.rootInActiveWindow?.let(::findConfirm) },
                        left,
                    )
                } catch (_: java.util.concurrent.TimeoutException) { }
            }
            if (button != null) {
                var node: AccessibilityNodeInfo? = button
                while (node != null) {
                    if (node.isClickable) {
                        node.performAction(AccessibilityNodeInfo.ACTION_CLICK)
                        break
                    }
                    node = node.parent
                }
            }
        }
        consent = VpnService.prepare(context) ?: return
        error("VPN consent still missing: $consent")
    }

    private fun findConfirm(root: AccessibilityNodeInfo): AccessibilityNodeInfo? {
        val labels = listOf("OK", "Allow", "Connect", "Accept")
        for (label in labels) {
            val hit = root.findAccessibilityNodeInfosByText(label).firstOrNull { it.isVisibleToUser }
            if (hit != null) return hit
        }
        return null
    }
}
