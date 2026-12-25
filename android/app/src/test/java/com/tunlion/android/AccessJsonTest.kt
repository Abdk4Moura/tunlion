package com.tunlion.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.TimeZone

/** The access contract (desktop/common/access-contract, the brief's section 6) read by the one parser, and its words. */
class AccessJsonTest {
    companion object {
        fun fixture(name: String): String = listOf("../../desktop/common/access-contract", "../desktop/common/access-contract", "desktop/common/access-contract")
            .map { File(it, name) }.first { it.isFile }.readText()
        const val NOW = 1796394900L
        val UTC: TimeZone = TimeZone.getTimeZone("UTC")
    }

    private val rules = AccessJson.rules(fixture("rules.json"))
    private val groups = AccessJson.groups(fixture("groups.json"))

    @Test fun rulesAndGroupsReadAsTheCoreSaysThem() {
        assertEquals(5, rules.size)
        val all = rules[0]
        assertEquals("@all", all.who.shown)
        assertEquals("@all may open a shell on servers", AccessWords.shown(all))
        assertEquals(listOf("build-1", "dovm"), all.onMatches)
        assertTrue(rules[1].never)
        assertTrue(rules[4].queued)
        assertEquals("sam", rules[4].who.name)
        assertTrue("a device selector carries its key", rules[4].who.key?.length == 64)
        assertEquals(listOf("pixel", "pop-os"), groups.first { it.name == "@default" }.members)
        assertTrue(groups.first { it.name == "@all" }.computed)
    }

    @Test fun aGrantCutByANeverSaysSoAndNamesWhoItCuts() {
        assertEquals("except guests (never)", AccessWords.except(rules[0], rules))
        assertEquals(listOf("guest-ipad"), AccessWords.overriddenFor(rules[0], rules))
        assertTrue(AccessWords.matchLines(rules[0], rules).contains("Overridden: guest-ipad"))
        assertNull(AccessWords.except(rules[2], rules))
    }

    @Test fun countsAreTheCoresMatchesAndAPatternShowsItsNames() {
        assertEquals("10 → 2", AccessWords.counts(rules[0]))
        assertEquals("1 → 2", AccessWords.counts(rules[1]))
        assertEquals("web-1, web-2 → pixel, pop-os", AccessWords.counts(rules[2]))
        assertEquals("until Fri 18:00", AccessWords.until(rules[3].until, NOW, UTC))
    }

    @Test fun queuedIsKeyedOnQueuedNeverOnOk() {
        val q = AccessJson.outcome(fixture("queued.json"))
        assertTrue(q is AccessOutcome.Queued)
        assertTrue(AccessJson.outcome("""{"ok":true,"queued":true}""") is AccessOutcome.Queued)
        assertTrue(AccessJson.outcome("""{"ok":false,"error":{"code":"x","exit":17,"message":"m"}}""") is AccessOutcome.Queued)
        assertEquals(AccessOutcome.Done, AccessJson.outcome("""{"ok":true}"""))
        val e = AccessJson.outcome(fixture("error.json")) as AccessOutcome.Refused
        assertNull(e.rule)
    }

    @Test fun aRefusalNamesItsRuleOrNone() {
        assertEquals(rules[1].name, AccessJson.refusal(fixture("refused.json"))?.rule)
        assertNull(AccessJson.refusal("""{"ok":false,"error":{"code":"denied","exit":4,"message":"no rule","rule":null}}""")?.rule)
        assertNull(AccessJson.refusal(null))
    }

    @Test fun servicesAndServiceGroupsAreShownNotRefused() {
        val r = AccessJson.rules("""{"ok":true,"rules":[{"name":"a","kind":"grant","who":{"type":"group","name":"laptops"},"verb":"connect",
            "on":{"type":"service","name":"nas","service":"jellyfin","key":"00"},"until":null,"who_matches":[],"on_matches":[],"overridden_by":[],
            "sentence":"s","signed_by":"m","state":"counts"},{"name":"b","kind":"grant","who":{"type":"mesh","name":"home"},"verb":"connect",
            "on":{"type":"service_group","name":"media"},"until":null,"who_matches":[],"on_matches":[],"overridden_by":[],"sentence":"s","signed_by":"m","state":"counts"}]}""")
        assertEquals("jellyfin on nas", r[0].on.shown)
        assertEquals("media", r[1].on.shown)
    }

    @Test fun theEffectIsTheCoresPreviewInWords() {
        assertEquals(listOf("mac, pixel, pop-os gain open a shell on build-1, dovm."), AccessWords.effect(AccessJson.preview(fixture("preview-grant.json"))))
        assertEquals("If added to laptops: build-1 gains open folders on dovm (until Fri 18:00).",
            AccessWords.groupEffect(true, "laptops", AccessJson.preview(fixture("preview-group-add.json")), rules, NOW, UTC))
        assertEquals(listOf("No device gains or loses access."), AccessWords.effect(AccessPreview(emptyList(), emptyList(), "")))
    }

    /** The verb decides the preposition, from the one table the desktop reads too
     *  (desktop/common/access-contract/verbs.json): "send files to", never "send files on". */
    @Test fun theEffectSaysEachVerbWithItsOwnPreposition() {
        val p = AccessPreview(listOf(AccessGain("web-1", "pop-os", "files"), AccessGain("mac", "dovm", "shell")), emptyList(), "")
        assertEquals(listOf("mac gains open a shell on dovm.", "web-1 gains send files to pop-os."), AccessWords.effect(p).sorted())
        val table = File("../../desktop/common/access-contract/verbs.json").readText()
        for (v in listOf("shell", "files", "folders", "connect")) {
            assertTrue("$v is worded from verbs.json", table.contains("\"verb\": \"$v\", \"phrase\": \"${AccessWords.verb(v)}\", \"prep\": \"${AccessWords.prep(v)}\""))
        }
        assertEquals("route 10.0.0.0/8", AccessWords.verb("route:10.0.0.0/8"))
        assertEquals("via", AccessWords.prep("route:10.0.0.0/8"))
    }

    /** Groups carry a stable id; a name two renames dispute shows both, never "null". */
    @Test fun aGroupKeepsItsIdAndADisputedNameShowsBoth() {
        val id = "0123456789abcdef0123456789abcdef"
        val g = AccessJson.groups("""{"ok":true,"groups":[{"id":"$id","name":null,"names":["alpha","beta"],"kind":"devices","members":["dovm"],"rules":[]}]}""")
        assertEquals("alpha / beta", g[0].name)
        assertEquals(id, g[0].id)
        val sel = AccessSelector.of(org.json.JSONObject("""{"type":"group","name":"servers","id":"$id"}"""))
        assertEquals(id, sel.id)
    }

    @Test fun othersCanComeFromTheirRules() {
        val lines = AccessWords.othersCan("build-1", rules)
        assertEquals(listOf("open a shell", "never open a shell"), lines.map { it.what })
        assertEquals("9 devices", lines[0].who)
        assertEquals("guests (1 device)", lines[1].who)
        assertEquals("From the rule itself", "guests never open a shell on servers", lines[1].from)
        assertTrue("a queued rule is not a line", lines.none { it.rule == rules[4].name })
        assertEquals(listOf("servers"), AccessWords.groupsOf("build-1", groups))
    }

    @Test fun aServiceGroupIsReadAndIsNeverADevicesGroup() {
        val web = groups.first { it.name == "web-services" }
        assertEquals("services", web.kind)
        assertEquals(listOf("jellyfin on nas"), web.members)
        assertTrue(AccessWords.groupsOf("jellyfin on nas", groups).isEmpty())
    }

    @Test fun groupNamesYouMakeNeverStartWithAt() {
        assertTrue(AccessWords.groupNameProblem("@x", emptyList()) != null)
        assertTrue(AccessWords.groupNameProblem("servers", listOf("servers")) != null)
        assertNull(AccessWords.groupNameProblem("phones", listOf("servers")))
    }
}
