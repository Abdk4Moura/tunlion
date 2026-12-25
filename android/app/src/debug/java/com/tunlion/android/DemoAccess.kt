package com.tunlion.android

import org.json.JSONArray
import org.json.JSONObject

/**
 * Design-loop demo of groups and rules, debug builds only: the access contract's fixtures
 * (desktop/common/access-contract), changed in memory as the screens ask. Its sets and previews are a
 * small stand-in so every screen can be walked; the core's own function decides for real.
 */
class DemoAccess {
    private val rules = JSONObject(AccessFixtures.rules).getJSONArray("rules")
    private val groups = JSONObject(AccessFixtures.groups).getJSONArray("groups")
    private var serial = 0

    private fun list(a: JSONArray) = (0 until a.length()).map { a.getJSONObject(it) }
    private fun names(a: JSONArray?) = if (a == null) emptyList() else (0 until a.length()).map { a.getString(it) }
    private fun group(name: String) = list(groups).firstOrNull { it.getString("name") == name }
    private fun all() = names(group("@all")?.getJSONArray("members"))

    private fun resolve(sel: JSONObject): List<String> = when (sel.optString("type")) {
        "all" -> all()
        "default" -> names(group("@default")?.getJSONArray("members"))
        "group", "service_group" -> names(group(sel.optString("name"))?.optJSONArray("members"))
        "pattern" -> AccessWords.patternMatches(sel.optString("name"), all() + list(groups).map { it.getString("name") }.filter { !it.startsWith("@") })
            .flatMap { n -> group(n)?.let { names(it.optJSONArray("members")) } ?: listOf(n) }.distinct().sorted()
        else -> listOf(sel.optString("name"))
    }

    private fun recompute() {
        val named = list(groups).filter { !it.optBoolean("computed") }
        // Service groups hold services, not devices: they never take a device out of @default.
        val grouped = named.filter { it.optString("kind", "devices") == "devices" }.flatMap { names(it.optJSONArray("members")) }.toSet()
        group("@default")?.put("members", JSONArray(all().filter { it !in grouped }))
        for (g in named) g.put("rules", JSONArray(list(rules).filter { r ->
            listOf(r.getJSONObject("who"), r.getJSONObject("on")).any { it.optString("type") == "group" && it.optString("name") == g.getString("name") }
        }.map { it.getString("name") }))
        for (r in list(rules)) {
            r.put("who_matches", JSONArray(resolve(r.getJSONObject("who")).sorted()))
            r.put("on_matches", JSONArray(resolve(r.getJSONObject("on")).sorted()))
        }
        val nevers = list(rules).filter { it.getString("kind") == "never" && it.getString("state") == "counts" }
        for (r in list(rules)) {
            val cut = if (r.getString("kind") == "never") emptyList() else nevers.filter { n ->
                n.getString("verb") == r.getString("verb") && names(n.getJSONArray("who_matches")).any { it in names(r.getJSONArray("who_matches")) } &&
                    names(n.getJSONArray("on_matches")).any { it in names(r.getJSONArray("on_matches")) }
            }.map { it.getString("name") }
            r.put("overridden_by", JSONArray(cut))
        }
    }

    /** Who may do what where, now: each counting grant's pairs, less what a never takes. */
    private fun access(): Set<Triple<String, String, String>> {
        val rs = list(rules).filter { it.getString("state") == "counts" }
        fun pairs(r: JSONObject) = names(r.getJSONArray("who_matches")).flatMap { w -> names(r.getJSONArray("on_matches")).map { o -> Triple(w, o, r.getString("verb")) } }
        val cut = rs.filter { it.getString("kind") == "never" }.flatMap(::pairs).toSet()
        return rs.filter { it.getString("kind") == "grant" }.flatMap(::pairs).filter { it !in cut && it.first != it.second }.toSet()
    }

    private fun snapshot() = Pair(rules.toString(), groups.toString())
    private fun restore(s: Pair<String, String>) {
        val r = JSONArray(s.first); val g = JSONArray(s.second)
        while (rules.length() > 0) rules.remove(0); while (groups.length() > 0) groups.remove(0)
        for (i in 0 until r.length()) rules.put(r.get(i)); for (i in 0 until g.length()) groups.put(g.get(i))
    }

    private fun sel(s: AccessSelector) = JSONObject().put("type", s.type).apply { if (s.name.isNotEmpty()) put("name", s.name) }

    private fun change(c: AccessChange) {
        when (c) {
            is AccessChange.Rule -> rules.put(JSONObject().put("name", "demo%060d".format(++serial)).put("kind", c.kind)
                .put("who", sel(c.who)).put("verb", c.verb).put("on", sel(c.on)).put("until", c.until ?: JSONObject.NULL)
                .put("sentence", "${c.who.shown} ${if (c.kind == "never") "never" else "may"} ${AccessWords.verb(c.verb)} ${AccessWords.prep(c.verb)} ${c.on.shown}")
                .put("signed_by", "Pixel 6a").put("state", "counts"))
            is AccessChange.Revoke, is AccessChange.Discard -> {
                val n = if (c is AccessChange.Revoke) c.rule else (c as AccessChange.Discard).rule
                list(rules).indexOfFirst { it.getString("name") == n }.takeIf { it >= 0 }?.let { rules.remove(it) }
            }
            is AccessChange.Extend -> list(rules).firstOrNull { it.getString("name") == c.rule }?.put("until", c.until)
            is AccessChange.Confirm -> list(rules).firstOrNull { it.getString("name") == c.rule }?.put("state", "counts")
            is AccessChange.GroupAdd -> {
                val g = group(c.group) ?: JSONObject().put("name", c.group).put("kind", "devices").put("members", JSONArray()).put("rules", JSONArray())
                    .also { new -> groups.put(new); reorder() }
                val m = names(g.getJSONArray("members")).toMutableSet().apply { add(c.device) }
                g.put("members", JSONArray(m.sorted()))
            }
            is AccessChange.GroupRemove -> group(c.group)?.let { g -> g.put("members", JSONArray(names(g.getJSONArray("members")).filter { it != c.device })) }
        }
        recompute()
    }

    /** Named groups by name, then @default and @all. */
    private fun reorder() {
        val all = list(groups)
        val computed = all.filter { it.optBoolean("computed") }.sortedBy { if (it.getString("name") == "@default") 0 else 1 }
        val named = all.filter { !it.optBoolean("computed") }.sortedBy { it.getString("name") }
        while (groups.length() > 0) groups.remove(0)
        (named + computed).forEach { groups.put(it) }
    }

    fun rules(): String = JSONObject().put("ok", true).put("rules", rules).toString()
    fun groups(): String = JSONObject().put("ok", true).put("groups", groups).toString()

    fun preview(c: AccessChange): String {
        // The fixtures' stored matches, re-resolved the way change() will: the diff is the change alone.
        recompute()
        val saved = snapshot()
        val before = access()
        change(c)
        val after = access()
        restore(saved)
        fun arr(s: Set<Triple<String, String, String>>) = JSONArray(s.sortedWith(compareBy({ it.first }, { it.second })).map {
            JSONObject().put("device", it.first).put("on", it.second).put("verb", it.third) })
        return JSONObject().put("ok", true).put("gains", arr(after - before)).put("loses", arr(before - after))
            .put("sentence", when (c) { is AccessChange.GroupAdd -> "${c.device} joins ${c.group}"; is AccessChange.GroupRemove -> "${c.device} leaves ${c.group}"; else -> "" })
            .toString()
    }

    fun apply(c: AccessChange): String {
        if (c is AccessChange.Rule && c.who.type == "device" && c.who.name == "sam") return AccessFixtures.queued
        change(c)
        return JSONObject().put("ok", true).toString()
    }

    fun lastRefusal(): String = AccessFixtures.refused
}
