package com.tunlion.android

/** Sample requests, networks and one router (build-1), debug builds only. Nothing is signed. */
class DemoNet(private val keyOf: (String) -> String) {
    private val grant = CoreButtons("Confirm with fingerprint", "Cancel", true)
    private fun lengths(what: String) = listOf(
        CorePhoneLength("3d", "3 days", "Let $what, for 3 days, until Mon 7 Dec 14:35"),
        CorePhoneLength("1h", "1 hour", "Let $what, for 1 hour, until Fri 4 Dec 15:35"),
        CorePhoneLength("7d", "7 days", "Let $what, for 7 days, until Fri 11 Dec 14:35"),
    )

    var requests = listOf(
        CorePhoneRequest("demo-net", CorePhoneRequestKind.NETWORK, "laptop asks to use build-1's network 192.168.1.0/24",
            "laptop", "your device", CoreButtons("Confirm with fingerprint", "Decline", true), null, lengths("laptop route 192.168.1.0/24 through build-1"), "3d", true, true, null),
        CorePhoneRequest("demo-exit", CorePhoneRequestKind.EXIT, "jane-laptop asks to use build-1 as exit node",
            "jane-laptop", "person", CoreButtons("Allow with fingerprint", "No, keep off", false), "All of jane-laptop's internet traffic would go out through build-1.",
            lengths("jane-laptop route 0.0.0.0/0 through build-1"), "3d", true, true, null),
    )
        private set

    var networks = listOf(
        CorePhoneNetwork(keyOf("build-1"), "build-1", "192.168.1.0/24", CoreNetworkState.IN_USE),
        CorePhoneNetwork(keyOf("build-1"), "build-1", "10.40.0.0/16", CoreNetworkState.NOT_GRANTED),
        CorePhoneNetwork(keyOf("nas"), "nas", "172.16.8.0/24", CoreNetworkState.ASKED),
    )
        private set

    fun answer(id: String, approve: Boolean): CoreOwnerActionResult<String> {
        val r = requests.firstOrNull { it.id == id } ?: return CoreOwnerActionResult.Failed("that request is gone")
        requests = requests - r
        return CoreOwnerActionResult.Ok("${if (approve) "approved" else "declined"}: ${r.title}")
    }

    fun ask(routerKey: String, cidr: String): CoreOwnerActionResult<String> {
        networks = networks.map { if (it.routerKey == routerKey && it.cidr == cidr) it.copy(state = CoreNetworkState.ASKED) else it }
        return CoreOwnerActionResult.Ok("asked to use the network $cidr")
    }

    fun grantScreen(who: String, verb: String): CoreOwnerActionResult<CoreOwnerActionScreen> {
        val exit = verb.endsWith("exit")
        val what = if (exit) "Let $who route 0.0.0.0/0 through build-1" else "Let $who route ${verb.removePrefix("route:")} through build-1"
        return CoreOwnerActionResult.Ok(CoreOwnerActionScreen("Grant", listOfNotNull("$what, for 3 days, until Mon 7 Dec 14:35",
            "All of $who's internet traffic would go out through build-1.".takeIf { exit }), emptyList(), "Sign it?", false))
    }

    fun page(routerKey: String): CoreRouterPage? = if (routerKey != keyOf("build-1")) null else CoreRouterPage(
        routerKey, "build-1", true,
        listOf(CoreRouterNetwork("192.168.1.0/24", listOf(CoreRouterUser("laptop", "g1"), CoreRouterUser("nas", "g2"))),
            CoreRouterNetwork("10.40.0.0/16", emptyList())),
        listOf(CoreRouterUser("laptop", "g3")),
        listOf(CoreGrantChoice("route:192.168.1.0/24", "Use build-1's network 192.168.1.0/24", grant),
            CoreGrantChoice("route:10.40.0.0/16", "Use build-1's network 10.40.0.0/16", grant),
            CoreGrantChoice("route:exit", "Use build-1 as exit node", CoreButtons("Confirm with fingerprint", "No, keep off", false))),
    )
}
