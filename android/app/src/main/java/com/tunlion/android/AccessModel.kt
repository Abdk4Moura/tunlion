package com.tunlion.android

import org.json.JSONArray
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Groups and rules, as the core reports them: the brief's section 6 JSON
 * (`rules --json`, `groups --json`, `--preview --json`, the error and queued
 * shapes), read by this one parser. The screens compute no membership: every
 * match list and count shown is the core's.
 */

/** Who or what a rule names: device, group, all, default, pattern, mesh, service, service_group. */
/** `id`: a group's stable id (32 hex), so a rule keeps its group through a rename. */
data class AccessSelector(val type: String, val name: String = "", val key: String? = null, val service: String? = null, val id: String? = null) {
    /** As a rule's sentence writes it: "@all", "@default", "servers", "jellyfin on nas". */
    val shown: String get() = when (type) {
        "all" -> "@all"
        "default" -> "@default"
        "service" -> if (service != null) "$service on $name" else name
        else -> name
    }
    /** The picker's word for its kind. */
    val kindWord: String get() = when (type) {
        "all" -> "everyone"
        "default" -> "ungrouped"
        "pattern" -> "pattern"
        "device" -> "device"
        "group" -> "group"
        "service" -> "service"
        "service_group" -> "service group"
        else -> type
    }
    val computed: Boolean get() = type == "all" || type == "default"

    companion object {
        val ALL = AccessSelector("all")
        val DEFAULT = AccessSelector("default")
        fun of(o: JSONObject?): AccessSelector = if (o == null) AccessSelector("unknown") else AccessSelector(
            o.optString("type", "unknown"), o.optString("name", ""),
            o.optString("key").takeIf { it.isNotEmpty() && !o.isNull("key") },
            o.optString("service").takeIf { it.isNotEmpty() && !o.isNull("service") },
            o.optString("id").takeIf { it.length == 32 && !o.isNull("id") })
        /** A group page's selector: "@all" and "@default" are the computed sets. */
        fun ofGroupName(name: String): AccessSelector = when (name) {
            "@all" -> ALL
            "@default" -> DEFAULT
            else -> AccessSelector("group", name)
        }
    }
}

data class AccessRule(
    val name: String,
    val kind: String,
    val who: AccessSelector,
    val verb: String,
    val on: AccessSelector,
    /** Unix seconds, or null for until revoked. */
    val until: Long?,
    val whoMatches: List<String>,
    val onMatches: List<String>,
    val overriddenBy: List<String>,
    val sentence: String,
    val signedBy: String,
    /** counts, queued, ended, revoked. */
    val state: String,
    /** A never's live allowances: one person, one device, one verb let through anyway; the never stays. */
    val allowances: List<AccessAllowance> = emptyList(),
) {
    val never: Boolean get() = kind == "never"
    val queued: Boolean get() = state == "queued"
    val counts: Boolean get() = state == "counts"
}

/** "Allow it anyway": [subject] may [verb] on [device] past a never, until [until] (null: until ended). [name] ends it. */
data class AccessAllowance(val name: String, val subject: String, val device: String, val verb: String, val until: Long?, val signedBy: String)

/** `name` is the name as shown: while two renames dispute it, both, joined with " / ". `id` is "" for @default and @all. */
data class AccessGroup(val name: String, val kind: String, val members: List<String>, val rules: List<String>, val computed: Boolean, val id: String = "")

data class AccessGain(val device: String, val on: String, val verb: String)

data class AccessPreview(val gains: List<AccessGain>, val loses: List<AccessGain>, val sentence: String)

/** What a change came to. Queued is never done; a refusal says its rule when there is one. */
sealed interface AccessOutcome {
    data object Done : AccessOutcome
    data class Queued(val message: String) : AccessOutcome
    data class Refused(val message: String, val rule: String?, val code: String) : AccessOutcome
}

/** A change the screens ask the core for, previewed first, then made with owner proof. */
sealed interface AccessChange {
    data class Rule(val kind: String, val who: AccessSelector, val verb: String, val on: AccessSelector, val until: Long?) : AccessChange
    data class Revoke(val rule: String) : AccessChange
    /** A new end for a rule with one: the same rule again, until [until], in place of the old. */
    data class Extend(val rule: String, val until: Long) : AccessChange
    /** A queued rule (`pending confirm NAME`, `pending discard NAME`). */
    data class Confirm(val rule: String) : AccessChange
    data class Discard(val rule: String) : AccessChange
    data class GroupAdd(val group: String, val device: String) : AccessChange
    data class GroupRemove(val group: String, val device: String) : AccessChange
}

/** One refused action, from the error shape: its words and the rule that refused it (null: no rule allows it). */
data class AccessRefusal(val message: String, val rule: String?)

/** The section 6 JSON, read. Anything malformed is a failure with the core's words, never a guess. */
object AccessJson {
    class Failure(message: String) : Exception(message)

    private fun strings(a: JSONArray?): List<String> = if (a == null) emptyList() else (0 until a.length()).map { a.optString(it) }

    private fun obj(json: String): JSONObject = try { JSONObject(json) } catch (e: Exception) { throw Failure("The core's answer could not be read.") }

    private fun requireOk(o: JSONObject) {
        if (o.optBoolean("ok", false)) return
        throw Failure(o.optJSONObject("error")?.optString("message")?.takeIf { it.isNotBlank() } ?: "The core said no.")
    }

    fun rules(json: String): List<AccessRule> {
        val o = obj(json); requireOk(o)
        val a = o.optJSONArray("rules") ?: JSONArray()
        return (0 until a.length()).map { i ->
            val r = a.getJSONObject(i)
            AccessRule(r.optString("name"), r.optString("kind", "grant"), AccessSelector.of(r.optJSONObject("who")),
                r.optString("verb"), AccessSelector.of(r.optJSONObject("on")),
                if (r.isNull("until") || !r.has("until")) null else r.optLong("until"),
                strings(r.optJSONArray("who_matches")), strings(r.optJSONArray("on_matches")),
                strings(r.optJSONArray("overridden_by")), r.optString("sentence"), r.optString("signed_by"),
                r.optString("state", "counts"), allowances(r.optJSONArray("allowances")))
        }
    }

    private fun allowances(a: JSONArray?): List<AccessAllowance> = if (a == null) emptyList() else (0 until a.length()).map {
        val x = a.getJSONObject(it)
        AccessAllowance(x.optString("name"), x.optString("subject"), x.optString("device"), x.optString("verb"),
            if (x.isNull("until") || !x.has("until")) null else x.optLong("until"), x.optString("signed_by"))
    }

    /** The core's clock when it answered (`now`, Unix seconds): what every end and time left is worded against. */
    fun now(json: String): Long? = obj(json).let { o -> if (o.has("now") && !o.isNull("now")) o.optLong("now") else null }

    fun groups(json: String): List<AccessGroup> {
        val o = obj(json); requireOk(o)
        val a = o.optJSONArray("groups") ?: JSONArray()
        return (0 until a.length()).map { i ->
            val g = a.getJSONObject(i)
            val name = if (g.isNull("name") && g.has("names")) strings(g.optJSONArray("names")).joinToString(" / ") else g.optString("name")
            AccessGroup(name, g.optString("kind", "devices"), strings(g.optJSONArray("members")),
                strings(g.optJSONArray("rules")), g.optBoolean("computed", false), g.optString("id").takeIf { it.length == 32 && !g.isNull("id") } ?: "")
        }
    }

    private fun gains(a: JSONArray?): List<AccessGain> = if (a == null) emptyList() else (0 until a.length()).map {
        val g = a.getJSONObject(it); AccessGain(g.optString("device"), g.optString("on"), g.optString("verb"))
    }

    fun preview(json: String): AccessPreview {
        val o = obj(json); requireOk(o)
        return AccessPreview(gains(o.optJSONArray("gains")), gains(o.optJSONArray("loses")), o.optString("sentence"))
    }

    /** A change's answer: queued is keyed on `queued: true` or exit 17, never on `ok`. */
    fun outcome(json: String): AccessOutcome {
        val o = try { JSONObject(json) } catch (e: Exception) { return AccessOutcome.Refused("The core's answer could not be read. Nothing is shown as done.", null, "unreadable") }
        val error = o.optJSONObject("error")
        if (o.optBoolean("queued", false) || error?.optInt("exit") == 17)
            return AccessOutcome.Queued(error?.optString("message")?.takeIf { it.isNotBlank() } ?: "Queued for owner approval. Nothing has changed yet.")
        if (o.optBoolean("ok", false)) return AccessOutcome.Done
        return AccessOutcome.Refused(error?.optString("message")?.takeIf { it.isNotBlank() } ?: "The core said no.",
            error?.let { e -> if (e.isNull("rule")) null else e.optString("rule").takeIf { it.isNotEmpty() } },
            error?.optString("code").orEmpty())
    }

    fun refusal(json: String?): AccessRefusal? {
        if (json.isNullOrBlank()) return null
        return when (val o = outcome(json)) {
            is AccessOutcome.Refused -> AccessRefusal(o.message, o.rule)
            else -> null
        }
    }

    fun unavailable(message: String): String = error("unavailable", 2, message)

    /** The error shape: what a call that could not answer says, in the core's words. */
    fun error(code: String, exit: Int, message: String): String = JSONObject().put("ok", false)
        .put("error", JSONObject().put("code", code).put("exit", exit).put("message", message)).toString()

    /** Each device the groups answer names, with its key (`devices`): how a change names a device. */
    fun devices(json: String): List<AccessDeviceKey> {
        val o = obj(json); requireOk(o)
        val a = o.optJSONArray("devices") ?: JSONArray()
        return (0 until a.length()).map { a.getJSONObject(it) }.map { AccessDeviceKey(it.optString("name"), it.optString("key")) }
    }
}

/** A device's name as the core shows it, and its key (64 hex). */
data class AccessDeviceKey(val name: String, val key: String)

/**
 * A change as the core's request (`access_preview` / `access_apply`): devices by their key and groups by
 * their id, found in the groups answer the screens were drawn from when the screen only had the name.
 * A name the answer does not hold, or holds twice, is a failure in words; nothing is guessed.
 */
object AccessRequest {
    fun of(change: AccessChange, groupsJson: String): String {
        val groups = AccessJson.groups(groupsJson)
        val devices = AccessJson.devices(groupsJson)
        fun key(name: String): String {
            val hits = devices.filter { it.name == name }.map { it.key }.distinct()
            return when (hits.size) {
                1 -> hits[0]
                0 -> throw AccessJson.Failure("$name is not one of the devices the core lists now. Read the rules again.")
                else -> throw AccessJson.Failure("Two devices are called $name, so it can't be picked by name. Rename one first.")
            }
        }
        fun groupId(name: String): String? = groups.filter { !it.computed && it.name == name && it.id.isNotEmpty() }.map { it.id }.distinct()
            .let { if (it.size > 1) throw AccessJson.Failure("Two groups are called $name. Rename one first.") else it.firstOrNull() }
        fun sel(s: AccessSelector): JSONObject {
            val o = JSONObject().put("type", s.type)
            when (s.type) {
                "all", "default" -> Unit
                "pattern" -> o.put("name", s.name)
                "group", "service_group" -> o.put("id", s.id ?: groupId(s.name) ?: throw AccessJson.Failure("There is no group called ${s.name} now."))
                "device" -> o.put("key", s.key ?: key(s.name))
                "service" -> o.put("key", s.key ?: key(s.name)).put("service", s.service.orEmpty())
                else -> throw AccessJson.Failure("A rule can't name a ${s.kindWord} here.")
            }
            return o
        }
        val o = JSONObject()
        when (change) {
            is AccessChange.Rule -> {
                o.put("op", if (change.kind == "never") "never" else "grant").put("who", sel(change.who)).put("verb", change.verb).put("on", sel(change.on))
                if (change.kind != "never") o.put("until", change.until ?: JSONObject.NULL)
            }
            // A grant, a never or an allowance, by the name the rules answer gives it.
            is AccessChange.Revoke -> o.put("op", "revoke").put("name", change.rule)
            is AccessChange.Extend -> o.put("op", "extend").put("name", change.rule).put("until", change.until)
            is AccessChange.GroupAdd -> o.put("op", "group_add")
                .put("group", groupId(change.group)?.let { JSONObject().put("id", it) } ?: JSONObject().put("name", change.group))
                .put("devices", JSONArray().put(key(change.device)))
            is AccessChange.GroupRemove -> o.put("op", "group_remove")
                .put("group", JSONObject().put("id", groupId(change.group) ?: throw AccessJson.Failure("There is no group called ${change.group} now.")))
                .put("devices", JSONArray().put(key(change.device)))
            is AccessChange.Confirm, is AccessChange.Discard ->
                throw IllegalArgumentException("a queued change is confirmed or discarded by its name, not by a request")
        }
        return o.toString()
    }
}

/** The words the rules screens use, in the brief's and the designs' exact phrasing. Pure. */
object AccessWords {
    const val TITLE = "Rules"
    const val SUB = "Who can do what on your devices. Tap a rule to see who it reaches right now."
    const val ADD = "Add a rule"
    const val NEW = "New rule"
    const val QUEUED = "Queued · needs owner proof"
    const val CONFIRM = "Confirm with fingerprint"
    const val SAVE = "Save with fingerprint"
    const val WINS = "Wins over every grant"
    const val EFFECT = "Effect before saving"
    const val PREVIEW = "Preview before saving"
    const val REFUSED = "Refused action"
    const val OTHERS = "On this device, others can"
    const val NOT_AVAILABLE = "Rules and groups are not available on this phone yet."
    /** While a change waits on the chip key's prompt. */
    const val SIGNING = "Confirm with your fingerprint. Nothing changes until you do."
    val VERBS = listOf("shell", "files", "folders", "connect")

    /** "open a shell", "send files", "open folders", "connect", "route 10.0.0.0/8": the one verb table
     *  (desktop/common/access-contract/verbs.json), which the desktop reads too. */
    fun verb(v: String): String = AccessVerbs.TABLE[v]?.first
        ?: AccessVerbs.TABLE["route:"]?.takeIf { v.startsWith("route:") }?.first?.replace("{cidr}", v.removePrefix("route:"))
        ?: v

    /** The word between the verb and its target, from the same table: "send files to @default", "open a shell on servers". */
    fun prep(v: String): String = AccessVerbs.TABLE[v]?.second
        ?: AccessVerbs.TABLE["route:"]?.takeIf { v.startsWith("route:") }?.second
        ?: "on"

    /** "may open a shell on" or "never open a shell on". */
    fun middle(r: AccessRule): String = (if (r.never) "never " else "may ") + verb(r.verb) + " " + prep(r.verb)

    /** The rule's sentence: the core's own (`sentence`, the CLI's words), so both apps say a rule one way. */
    fun shown(r: AccessRule): String = r.sentence.ifBlank { "${r.who.shown} ${middle(r)} ${r.on.shown}" }

    /** "allowed anyway for pop-os on dovm until Fri 18:00". */
    fun allowedAnyway(a: AccessAllowance, now: Long?, tz: TimeZone = TimeZone.getDefault()): String =
        "allowed anyway for ${a.subject} on ${a.device} " + (if (a.until == null) "until ended" else if (now == null) "until a set time" else until(a.until, now, tz))

    fun devices(n: Int): String = if (n == 1) "1 device" else "$n devices"

    /**
     * The live count on a row: "10 → 2", or the names when a pattern names few ("web-1, web-2 → pixel, pop-os").
     */
    fun counts(r: AccessRule): String =
        if (r.who.type == "pattern" && r.whoMatches.size in 1..3 && r.onMatches.size in 1..3)
            r.whoMatches.joinToString(", ") + " → " + r.onMatches.joinToString(", ")
        else "${r.whoMatches.size} → ${r.onMatches.size}"

    /** The never rules that cut this grant now. */
    fun overriding(r: AccessRule, all: List<AccessRule>): List<AccessRule> = r.overriddenBy.mapNotNull { n -> all.firstOrNull { it.name == n } }

    /** "except guests (never)". */
    fun except(r: AccessRule, all: List<AccessRule>): String? =
        overriding(r, all).takeIf { it.isNotEmpty() }?.joinToString(", ", prefix = "except ") { "${it.who.shown} (never)" }

    /** The devices a never cuts out of this grant, as the core's matches say. */
    fun overriddenFor(r: AccessRule, all: List<AccessRule>): List<String> =
        overriding(r, all).flatMap { it.whoMatches }.filter { it in r.whoMatches }.distinct()

    /** The expanded lines: exactly who and what, now. */
    fun matchLines(r: AccessRule, all: List<AccessRule>): List<String> = buildList {
        if (r.who.type == "pattern") add("Pattern ${r.who.name} matches ${devices(r.whoMatches.size)} now (${r.whoMatches.joinToString(", ")}).")
        add("Who (${r.whoMatches.size}): " + r.whoMatches.joinToString(", ").ifEmpty { "no device now" })
        add("On (${r.onMatches.size}): " + r.onMatches.joinToString(", ").ifEmpty { "no device now" })
        val cut = overriddenFor(r, all)
        if (cut.isNotEmpty()) add("Overridden: " + cut.joinToString(", "))
    }

    private fun cal(t: Long, tz: TimeZone): Calendar = Calendar.getInstance(tz, Locale.ROOT).apply { timeInMillis = t * 1000 }

    /** "Fri 18:00" within the week, "12 Jan 18:00" beyond it. */
    fun at(t: Long, now: Long, tz: TimeZone = TimeZone.getDefault()): String {
        val f = if (t - now in 0 until 6 * 86_400L) "EEE HH:mm" else "d MMM HH:mm"
        return SimpleDateFormat(f, Locale.ENGLISH).apply { timeZone = tz }.format(Date(t * 1000))
    }

    fun until(t: Long?, now: Long, tz: TimeZone = TimeZone.getDefault()): String = if (t == null) "until revoked" else "until ${at(t, now, tz)}"

    /** The composer's ends: until revoked, for 1 hour, and the end of this working week (Fri 18:00). */
    fun untilChoices(now: Long, tz: TimeZone = TimeZone.getDefault()): List<Pair<String, Long?>> {
        val c = cal(now, tz)
        c.set(Calendar.HOUR_OF_DAY, 18); c.set(Calendar.MINUTE, 0); c.set(Calendar.SECOND, 0); c.set(Calendar.MILLISECOND, 0)
        while (c.get(Calendar.DAY_OF_WEEK) != Calendar.FRIDAY || c.timeInMillis / 1000 <= now) c.add(Calendar.DAY_OF_MONTH, 1)
        val fri = c.timeInMillis / 1000
        return listOf("until revoked" to null, "for 1 hour" to now + 3600, "until ${at(fri, now, tz)}" to fri)
    }

    /**
     * A preview in words: "mac, pixel, pop-os gain open a shell on build-1, dovm." Devices with the same
     * targets share a line. None either way says so.
     */
    fun effect(p: AccessPreview, untilFor: (AccessGain) -> String? = { null }): List<String> {
        fun lines(list: List<AccessGain>, one: String, many: String): List<String> =
            list.groupBy { it.verb }.flatMap { (verb, gs) ->
                gs.groupBy { it.device }.mapValues { (_, v) -> v.map { it.on }.distinct().sorted() }
                    .entries.groupBy({ it.value }, { it.key }).map { (ons, devs) ->
                        val end = gs.firstNotNullOfOrNull { g -> untilFor(g) }?.let { " ($it)" }.orEmpty()
                        devs.sorted().joinToString(", ") + " " + (if (devs.size == 1) one else many) + " " + verb(verb) + " " + prep(verb) + " " + ons.joinToString(", ") + end + "."
                    }
            }
        val out = lines(p.gains, "gains", "gain") + lines(p.loses, "loses", "lose")
        return out.ifEmpty { listOf("No device gains or loses access.") }
    }

    /** The device page's preview: "If added to laptops: build-1 gains open folders on dovm (until Fri 18:00)." */
    /**
     * [device] and its [current] named groups, when given, put its move between @default and the named groups first
     * (brief 7.3), as access.rs group_effect does: "build-1 leaves @default." or "build-1 joins @default."
     */
    fun groupEffect(add: Boolean, group: String, p: AccessPreview, rules: List<AccessRule>, now: Long?, tz: TimeZone = TimeZone.getDefault(),
        device: String = "", current: List<String>? = null): String {
        val untilFor = { g: AccessGain ->
            rules.firstOrNull { it.counts && !it.never && it.who.type == "group" && it.who.name == group && it.verb == g.verb && g.on in it.onMatches && it.until != null }
                ?.until?.let { u -> now?.let { until(u, it, tz) } }
        }
        val named = current?.filter { !it.startsWith("@") }
        val move = when {
            named == null -> ""
            add && named.isEmpty() -> "$device leaves @default. "
            !add && named == listOf(group) -> "$device joins @default. "
            else -> ""
        }
        return (if (add) "If added to $group: " else "If removed from $group: ") + move + effect(p, untilFor).joinToString(" ")
    }

    /** "On this device, others can": each counting rule that reaches [device], with the rule it comes from. */
    data class OthersLine(val what: String, val who: String, val from: String, val never: Boolean, val rule: String)

    fun othersCan(device: String, rules: List<AccessRule>): List<OthersLine> =
        rules.filter { it.counts && device in it.onMatches }.sortedBy { it.never }.map { r ->
            val n = if (r.never) r.whoMatches.size else (r.whoMatches - overriddenFor(r, rules).toSet()).size
            val who = if (r.never || r.who.type == "group") "${r.who.shown} (${devices(n)})" else devices(n)
            OthersLine((if (r.never) "never " else "") + verb(r.verb), who, shown(r), r.never, r.name)
        }

    /** The named groups a device is in, and whether it is in @default (none). */
    fun groupsOf(device: String, groups: List<AccessGroup>): List<String> = groups.filter { !it.computed && it.kind == "devices" && device in it.members }.map { it.name }

    /** How a computed set is made, on its read-only page. */
    fun computedLine(name: String): String? = when (name) {
        "@all" -> "@all: every live member of the mesh, @default plus every named group. Computed, so it is read-only."
        "@default" -> "@default: devices in no named group. Computed from membership, so it is read-only."
        else -> null
    }

    const val NAMED_LINE = "Named device group. Changes require fingerprint unlock once."

    /** A new group's name: names you make never start with @, and have no spaces. Null when fine. */
    fun groupNameProblem(name: String, existing: List<String>): String? = when {
        name.isBlank() -> "Give the group a name."
        name.startsWith("@") -> "Names you make never start with @."
        name.any { it.isWhitespace() } -> "A group name has no spaces."
        name.contains('*') -> "A group name can't contain *: that makes it a pattern."
        name in existing -> "There is already a group called $name."
        else -> null
    }

    /** What a pattern matches now, from names the core reported (shown as you type; the core decides on save). */
    fun patternMatches(pattern: String, names: List<String>): List<String> {
        if (pattern.isBlank()) return emptyList()
        val re = Regex(pattern.split('*').joinToString(".*") { Regex.escape(it) })
        return names.filter { re.matches(it) }.distinct().sorted()
    }
}
