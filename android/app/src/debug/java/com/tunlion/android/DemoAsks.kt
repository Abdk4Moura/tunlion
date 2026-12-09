package com.tunlion.android

/**
 * A stub of the frozen ask API v1 (ask-my-phone spec 10.3), debug builds only, for the
 * demo mesh. It stands where the core's `owner_asks`, `answer_owner_ask`,
 * `owner_ask_history` and `owner_freeze_device` will be, so the screens can be built
 * and reviewed before the core lands. Its words copy the spec's tables; the real
 * core words every line. Nothing is signed or sent. The right number is the
 * second choice of each card.
 */
class DemoAsks {
    private data class Ask(val card: CoreOwnerAskCard, val asker: String, val right: Int)

    private var generation = 1L
    private val asks = mutableListOf(
        ask("enrol", "laptop", "3f9a21c0", "Add ci-box to your devices", listOf("Until you remove it"), null,
            listOf(27, 64, 41), "1m ago"),
        ask("lockdown", "build-01", "b70e4d19", "Turn lockdown off on build-01", listOf("build-01 accepts shells and folders again."), null,
            listOf(83, 15, 52), "3m ago"),
    )
    private var flooded = true
    private val history = mutableListOf(
        CoreOwnerAskHistoryRow("Add nas to your devices", "Accepted", 0, "Tue 8 Dec 19:12"),
        CoreOwnerAskHistoryRow("Make a join key", "Declined", 0, "Tue 8 Dec 11:40"),
        CoreOwnerAskHistoryRow("Turn lockdown off on build-01", "Expired", 0, "Mon 7 Dec 22:05"),
        CoreOwnerAskHistoryRow("Freeze nas", "Not shown: asked too often", 0, "Mon 7 Dec 09:31"),
    )

    private fun ask(id: String, asker: String, fp8: String, title: String, detail: List<String>, warn: String?,
                    choices: List<Int>, ago: String) = Ask(CoreOwnerAskCard(
        askId = id.padEnd(64, '0'), title = title, sub = "asked by $asker ($fp8) · $ago", detail = detail, warn = warn,
        caution = "Only accept what you just started on $asker.", question = "Which number does $asker show?",
        choices = choices, state = CoreOwnerAskState.OPEN, stateLine = null,
        expiresAt = System.currentTimeMillis() / 1000 + 600, askerKey = asker.padEnd(64, '0')), asker, choices[1])

    private val shown = mutableSetOf<String>()

    @Synchronized fun generation() = generation

    @Synchronized fun markShown(askId: String) { shown += askId }

    @Synchronized fun asks(): CoreOwnerAsks = CoreOwnerAsks(
        cards = asks.map { it.card },
        floods = if (flooded) listOf(CoreOwnerAskFlood("old-desktop".padEnd(64, '0'),
            "old-desktop asked 7 times in 10 minutes. If that wasn't you, old-desktop may not be in your hands.",
            "Freeze old-desktop…")) else emptyList(),
        notices = asks.filter { it.card.state == CoreOwnerAskState.OPEN }.map {
            CoreOwnerAskNotice("ask-${it.asker}", it.card.title, it.card.sub, "A request is waiting")
        },
        generation = generation)

    @Synchronized fun answer(askId: String, number: Int, accept: Boolean): CoreOwnerAskAnswer {
        val i = asks.indexOfFirst { it.card.askId == askId }
        if (i < 0 || asks[i].card.state != CoreOwnerAskState.OPEN) return CoreOwnerAskAnswer(CoreOwnerAskResult.GONE, "")
        val a = asks[i]
        if (a.card.askId !in shown) return CoreOwnerAskAnswer(CoreOwnerAskResult.NOT_YET, "This request just changed. Check it, then choose again.")
        val (state, result, line) = when {
            !accept -> Triple(CoreOwnerAskState.DECLINED, CoreOwnerAskResult.DECLINED, "Declined. Nothing was signed.")
            number != a.right -> Triple(CoreOwnerAskState.DECLINED, CoreOwnerAskResult.WRONG_NUMBER, "That isn't the number on ${a.asker}. Nothing was signed.")
            else -> Triple(CoreOwnerAskState.ACCEPTED, CoreOwnerAskResult.ACCEPTED, "Accepted. Sent to ${a.asker}.")
        }
        asks[i] = a.copy(card = a.card.copy(state = state, stateLine = line))
        history.add(0, CoreOwnerAskHistoryRow(a.card.title, if (state == CoreOwnerAskState.ACCEPTED) "Accepted" else "Declined", 0,
            java.time.LocalTime.now().format(java.time.format.DateTimeFormatter.ofPattern("HH:mm"))))
        generation++
        return CoreOwnerAskAnswer(result, line)
    }

    @Synchronized fun history(): List<CoreOwnerAskHistoryRow> = history.toList()

    @Synchronized fun freeze(deviceKey: String): String {
        flooded = false
        generation++
        return "old-desktop is frozen. Its sessions are closing now."
    }
}
