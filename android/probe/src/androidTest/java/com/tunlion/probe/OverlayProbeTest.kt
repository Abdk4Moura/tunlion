package com.tunlion.probe

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Runs in a different application context from Tunlion. Resolution goes
 * through whatever DNS and routes Android installed for the phone, so this is
 * the system-wide view a browser or another app sees.
 */
@RunWith(AndroidJUnit4::class)
class OverlayProbeTest {
    private fun overlay(address: InetAddress): Boolean {
        val text = address.hostAddress ?: return false
        return text.startsWith(ProbeMarker.OVERLAY_V6) || text.startsWith(ProbeMarker.OVERLAY_V4)
    }

    @Test fun resolveHostByNameAndReachItOverTheOverlay() {
        val args = InstrumentationRegistry.getArguments()
        val host = requireNotNull(args.getString("host")) { "host argument required" }
        val port = requireNotNull(args.getString("port")).toInt()
        val expect = args.getString("expect") ?: "tunlion-vpn-ok"
        val path = args.getString("path") ?: "/"
        val resolved = InetAddress.getAllByName(host)
        val overlay = resolved.firstOrNull(::overlay)
        assertTrue("$host resolved to ${resolved.joinToString { it.hostAddress ?: "?" }}, no overlay address", overlay != null)
        val body = get(overlay!!, port, path)
        assertTrue("response was `$body`, expected `$expect`", body.contains(expect))
        println("PROBE_OVERLAY_OK host=$host resolved=${overlay.hostAddress} body=$body")

        args.getString("public")?.takeIf { it.isNotBlank() }?.let { name ->
            val public = InetAddress.getAllByName(name)
            assertTrue("public name $name resolved to nothing", public.isNotEmpty())
            assertTrue("public name $name resolved to an overlay address", public.none(::overlay))
            println("PROBE_PUBLIC_OK name=$name resolved=${public.joinToString { it.hostAddress ?: "?" }}")
        }
    }

    @Test fun exitTrafficReachesTheExitNodeOnlyAddress() {
        val args = InstrumentationRegistry.getArguments()
        val address = InetAddress.getByName(requireNotNull(args.getString("address")))
        val port = requireNotNull(args.getString("port")).toInt()
        val expect = args.getString("expect") ?: "tunlion-exit-ok"
        val body = get(address, port, args.getString("path") ?: "/")
        assertTrue("exit response was `$body`, expected `$expect`", body.contains(expect))
        println("PROBE_EXIT_OK address=${address.hostAddress} body=$body")
    }

    private fun get(address: InetAddress, port: Int, path: String): String {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(address, port), 15_000)
            socket.soTimeout = 15_000
            val request = "GET $path HTTP/1.0\r\nHost: $address\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray())
            socket.getOutputStream().flush()
            return socket.getInputStream().readBytes().toString(Charsets.UTF_8)
        }
    }
}
