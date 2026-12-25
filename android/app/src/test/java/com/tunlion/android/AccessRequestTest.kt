package com.tunlion.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/** A change as the core's request, over the contract's fixtures: devices by key, groups by id, nothing guessed. */
class AccessRequestTest {
    private val groups = AccessJsonTest.fixture("groups.json")
    private fun req(c: AccessChange) = JSONObject(AccessRequest.of(c, groups))
    private val dovm = "0bfeba714b655a514c35f64704be8928aa3e204286bff4207fd0712fc22bba85"
    private val servers = "28ee98a5d8e08cb4de2ff6f409440c5f"
    /** The same keys with the same values, in any order. */
    private fun same(expected: String, actual: JSONObject) {
        val e = JSONObject(expected)
        assertEquals("$actual", e.keys().asSequence().toSet(), actual.keys().asSequence().toSet())
        e.keys().forEach { assertEquals("$actual", e.get(it).toString(), actual.get(it).toString()) }
    }

    @Test fun theGroupsAnswerNamesEachDeviceWithItsKey() {
        val devices = AccessJson.devices(groups)
        assertEquals(AccessJson.groups(groups).first { it.name == "@all" }.members, devices.map { it.name })
        assertTrue(devices.all { it.key.length == 64 })
    }

    @Test fun aRuleNamesItsDevicesByKeyAndItsGroupsById() {
        val r = req(AccessChange.Rule("grant", AccessSelector("device", "dovm"), "shell", AccessSelector("group", "servers"), 1796407200L))
        assertEquals("grant", r.getString("op"))
        same("""{"type":"device","key":"$dovm"}""", r.getJSONObject("who"))
        same("""{"type":"group","id":"$servers"}""", r.getJSONObject("on"))
        assertEquals(1796407200L, r.getLong("until"))
        val n = req(AccessChange.Rule("never", AccessSelector.ALL, "files", AccessSelector("pattern", "web-*"), null))
        assertEquals("never", n.getString("op"))
        same("""{"type":"all"}""", n.getJSONObject("who"))
        same("""{"type":"pattern","name":"web-*"}""", n.getJSONObject("on"))
        assertTrue("a never has no end", !n.has("until"))
        assertTrue("until revoked", req(AccessChange.Rule("grant", AccessSelector.ALL, "files", AccessSelector.DEFAULT, null)).isNull("until"))
    }

    @Test fun aSelectorFromTheCoreKeepsTheKeyOrIdItCameWith() {
        val rule = AccessJson.rules(AccessJsonTest.fixture("rules.json"))[4]
        val r = req(AccessChange.Rule("grant", rule.who, rule.verb, rule.on, null))
        assertEquals(rule.who.key, r.getJSONObject("who").getString("key"))
    }

    @Test fun aGroupChangeNamesTheGroupByIdOrMakesItByName() {
        val add = req(AccessChange.GroupAdd("servers", "dovm"))
        assertEquals("group_add", add.getString("op"))
        assertEquals(servers, add.getJSONObject("group").getString("id"))
        assertEquals(dovm, add.getJSONArray("devices").getString(0))
        same("""{"name":"racks"}""", req(AccessChange.GroupAdd("racks", "dovm")).getJSONObject("group"))
        assertEquals(servers, req(AccessChange.GroupRemove("servers", "dovm")).getJSONObject("group").getString("id"))
    }

    @Test fun anEndOrANewEndNamesTheRule() {
        same("""{"op":"revoke","name":"abc"}""", req(AccessChange.Revoke("abc")))
        val e = req(AccessChange.Extend("abc", 1796410800L))
        assertEquals("extend", e.getString("op"))
        assertEquals("abc", e.getString("name"))
        assertEquals(1796410800L, e.getLong("until"))
    }

    @Test fun aNameTheAnswerDoesNotHoldOrHoldsTwiceIsRefusedInWords() {
        val unknown = assertThrows(AccessJson.Failure::class.java) { req(AccessChange.GroupAdd("servers", "nobody")) }
        assertEquals("nobody is not one of the devices the core lists now. Read the rules again.", unknown.message)
        assertThrows(AccessJson.Failure::class.java) { req(AccessChange.GroupRemove("racks", "dovm")) }
        val twice = """{"ok":true,"groups":[],"devices":[{"name":"mac","key":"${"a".repeat(64)}"},{"name":"mac","key":"${"b".repeat(64)}"}]}"""
        val e = assertThrows(AccessJson.Failure::class.java) { AccessRequest.of(AccessChange.Rule("grant", AccessSelector("device", "mac"), "files", AccessSelector.ALL, null), twice) }
        assertEquals("Two devices are called mac, so it can't be picked by name. Rename one first.", e.message)
    }
}
