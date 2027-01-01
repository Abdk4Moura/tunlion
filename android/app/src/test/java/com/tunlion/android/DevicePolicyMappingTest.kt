package com.tunlion.android

import org.junit.Assert.*
import org.junit.Test
import uniffi.tunlion_core.AccessState

/**
 * Pure JVM tests for the typed device-policy projection. No Android, no native
 * library: these pin the mapping the UI depends on, including the state the
 * adapter must never render as working access.
 */
class DevicePolicyMappingTest {

    @Test fun everyNativeAccessStateMapsOneToOne() {
        assertEquals(CoreAccessState.AVAILABLE, mapAccessState(AccessState.AVAILABLE))
        assertEquals(CoreAccessState.PENDING, mapAccessState(AccessState.PENDING))
        assertEquals(CoreAccessState.BLOCKED, mapAccessState(AccessState.BLOCKED))
        assertEquals(CoreAccessState.UNSUPPORTED, mapAccessState(AccessState.UNSUPPORTED))
        assertEquals(CoreAccessState.UNKNOWN, mapAccessState(AccessState.UNKNOWN))
        assertEquals(CoreAccessState.values().size,
            AccessState.values().map { mapAccessState(it) }.toSet().size)
    }

    private val at = { t: Long -> "t$t" }

    private fun policy(
        actions: List<CoreActionPolicy>,
        enrollment: CoreEnrollment = CoreEnrollment(CoreEnrollmentKind.PAIRED, emptyList(), null),
        delivery: CoreDelivery = CoreDelivery(CoreDeliveryKind.NOT_TRACKED, null),
        relationship: CoreRelationship = CoreRelationship.PAIRED,
        expires: Long? = null,
        revoked: Boolean = false,
    ) = CoreDevicePolicy("guest", "ab".repeat(32), relationship, expires, revoked, enrollment, delivery, actions)

    private fun device(relationship: CoreRelationship = CoreRelationship.PAIRED, actions: List<CoreAction> = emptyList(),
        revoked: Boolean = false, expiry: String? = null) =
        CoreDevice("id", "guest", null, null, "", false, false, relationship = relationship,
            actions = actions, revoked = revoked, expiry = expiry)

    /** Every shape the core can hand over, including the ones that carry nothing known. */
    private fun everyShape(): List<Pair<CoreDevice, CoreDevicePolicy?>> {
        val out = mutableListOf<Pair<CoreDevice, CoreDevicePolicy?>>()
        for (rel in CoreRelationship.values()) for (state in CoreAccessState.values()) {
            val acts = CoreActionKind.values().map { CoreAction(it, state, "core reason") }
            out += device(rel, acts) to null
            out += device(rel, acts, revoked = true, expiry = "") to null
            for (kind in CoreEnrollmentKind.values()) for (dk in CoreDeliveryKind.values()) for (src in CorePolicySource.values()) {
                val reason = if (kind == CoreEnrollmentKind.UNSUPPORTED) "principalKind 'guest-link' is not understood by this core version" else null
                out += device(rel, acts) to policy(
                    CoreActionKind.values().map { CoreActionPolicy(it, state, src, "This core profile does not serve folder mounts") },
                    CoreEnrollment(kind, emptyList(), reason), CoreDelivery(dk, null), rel)
            }
        }
        return out
    }

    @Test fun noDetailRowSaysUnknownOrUnsupported() {
        val banned = listOf("unknown", "unsupported", "n/a", "not available", "unavailable", "not known",
            "not recorded", "not tracked", "not understood", "not observed", "none")
        for ((d, p) in everyShape()) {
            for ((label, value) in deviceDetailRows(d, p, at)) {
                val text = "$label $value".lowercase()
                banned.forEach { assertFalse("'$label: $value' for $d / $p says '$it'", text.contains(it)) }
                assertTrue("an empty value is left out, not shown: $label", value.isNotBlank())
            }
        }
    }

    @Test fun actionsTheDeviceCannotUseAreLeftOut() {
        val rows = deviceDetailRows(device(), policy(listOf(
            CoreActionPolicy(CoreActionKind.SEND, CoreAccessState.UNKNOWN, CorePolicySource.LINK_FACTS, "not observed"),
            CoreActionPolicy(CoreActionKind.RECEIVE_INBOX, CoreAccessState.BLOCKED, CorePolicySource.ENROLLMENT_CEILING, "no"),
            CoreActionPolicy(CoreActionKind.TERMINAL, CoreAccessState.PENDING, CorePolicySource.GRANT_STORE, "on its way"),
            CoreActionPolicy(CoreActionKind.FOLDER, CoreAccessState.UNSUPPORTED, CorePolicySource.PROFILE, "not served"),
        ), delivery = CoreDelivery(CoreDeliveryKind.PENDING, null)), at)
        assertEquals(listOf("Joined" to "Paired with a code", "On its way to it" to "Terminal"), rows)
        // Only what works or is on its way can be revoked; a profile action is not ours to revoke.
        assertEquals(listOf(CoreActionKind.TERMINAL), revocableActions(policy(listOf(
            CoreActionPolicy(CoreActionKind.SEND, CoreAccessState.AVAILABLE, CorePolicySource.PROFILE, ""),
            CoreActionPolicy(CoreActionKind.TERMINAL, CoreAccessState.PENDING, CorePolicySource.GRANT_STORE, ""),
            CoreActionPolicy(CoreActionKind.FOLDER, CoreAccessState.UNSUPPORTED, CorePolicySource.GRANT_STORE, ""),
            CoreActionPolicy(CoreActionKind.RECEIVE_INBOX, CoreAccessState.UNKNOWN, CorePolicySource.RECORD, ""),
        ))))
        assertEquals(emptyList<CoreActionKind>(), revocableActions(null))
    }

    @Test fun theRowsAPersonUsesInOrder() {
        val rows = deviceDetailRows(device(), policy(emptyList(),
            enrollment = CoreEnrollment(CoreEnrollmentKind.DELEGATED, listOf("shell", "transfer"), null),
            delivery = CoreDelivery(CoreDeliveryKind.DELIVERED, 5L), expires = 9L, revoked = true), at)
        assertEquals(listOf(
            "Joined" to "With an invitation",
            "Invitation allows" to "shell, transfer",
            "Last change" to "Delivered t5",
            "Access ends" to "t9",
            "State" to "Cut off on this phone",
        ), rows)
        // Nothing known at all: no rows, so the fold is not drawn.
        assertEquals(emptyList<Pair<String, String>>(), deviceDetailRows(device(CoreRelationship.UNKNOWN), null, at))
        // Without a policy the snapshot's own facts still count.
        assertEquals(listOf("Joined" to "Your device", "Access ends" to "in 2 hours", "State" to "Cut off on this phone"),
            deviceDetailRows(device(CoreRelationship.FLEET, revoked = true, expiry = "in 2 hours"), null, at))
        // An admission shape the core cannot read falls back to the relationship, not its reason.
        assertEquals(listOf("Joined" to "For a while (temporary access)"), deviceDetailRows(device(),
            policy(emptyList(), CoreEnrollment(CoreEnrollmentKind.UNSUPPORTED, emptyList(), "not understood"),
                relationship = CoreRelationship.TEMPORARY), at))
    }

    @Test fun forgetReceiptNamesExactlyWhatTheLocalStoresDid() {
        val notice = removalNotice(CoreRemovalReceipt(
            mode = CoreRemovalMode.FORGET, name = "laptop", deviceKey = "ab".repeat(32),
            refusedUntil = 1_900_000_000L, recordRemoved = true,
            sessions = CoreSessionsSummary.ENDS_ON_RECHECK, localOnly = true,
            keyBlockWritten = true, keyBlocksLifted = emptyList(),
        ))
        assertEquals("Forgotten on this phone.", notice.title)
        assertEquals("laptop", notice.forgottenName)
        assertTrue(notice.lines.any { it == "The device record was removed from this phone." })
        assertTrue(notice.lines.any { it == "A key block now refuses the old device key until 2030-03-17T17:46:40Z." })
        assertTrue(notice.lines.any { it.contains("No live session was ended by this call") })
        assertTrue(notice.lines.any { it == "This phone wrote its own stores only. The device was not contacted and has not acknowledged anything." })
        // Nothing claims the device removed its own record.
        assertFalse(notice.lines.any { it.contains("was removed on the device") })
    }

    @Test fun cutOffAndRestoreReceiptsReadTheirOwnMode() {
        val cut = removalNotice(CoreRemovalReceipt(
            mode = CoreRemovalMode.CUT_OFF, name = "guest", deviceKey = null, refusedUntil = null,
            recordRemoved = false, sessions = CoreSessionsSummary.ENDS_ON_RECHECK,
            localOnly = true, keyBlockWritten = false, keyBlocksLifted = emptyList(),
        ))
        assertEquals("Cut off on this phone.", cut.title)
        assertNull("A cut off keeps the record; no restore is offered for it", cut.forgottenName)
        assertTrue(cut.lines.any { it == "The device record was kept on this phone and marked revoked." })
        assertTrue(cut.lines.any { it.contains("refused when it next rechecks") })

        val restore = removalNotice(CoreRemovalReceipt(
            mode = CoreRemovalMode.RESTORE, name = "laptop", deviceKey = "ab".repeat(32), refusedUntil = null,
            recordRemoved = false, sessions = CoreSessionsSummary.NOT_TOUCHED,
            localOnly = true, keyBlockWritten = false,
            keyBlocksLifted = listOf(CoreLiftedKeyBlock("laptop", 1_700_000_000L, "ab".repeat(32))),
        ))
        assertEquals("Local refusal lifted.", restore.title)
        assertNull(restore.forgottenName)
        assertTrue(restore.lines.any { it.contains("1 key block(s) were lifted") })
        assertTrue(restore.lines.any { it.contains("is not recreated") })
        assertTrue(restore.lines.any { it == "No session was examined or changed." })
    }

    @Test fun aCeilingHeldCapabilityIsRefusedAndOffersCutOff() {
        val receipt = CoreCapabilityReceipt(
            action = CoreActionKind.TERMINAL,
            capability = "shell",
            outcome = CoreCapabilityOutcome.NOT_REVOCABLE_BECAUSE_CEILING,
            signed = false,
            expiresAt = null,
            ceiling = listOf("shell", "transfer"),
        )
        val notice = capabilityNotice("guest", CoreCapabilityIntent.REVOKE, receipt)
        assertFalse("A ceiling refusal is never reported as success", notice.applied)
        assertEquals("Not revoked.", notice.title)
        assertTrue(notice.offerCutOff)
        assertTrue(notice.lines.any { it.contains("invitation ceiling (shell, transfer)") })
        assertTrue(notice.lines.any { it.contains("Cutting the device off ends the whole relationship") })

        // The other ceiling outcomes are refusals too, and none offer success.
        listOf(
            CoreCapabilityOutcome.NOT_GRANTABLE_BECAUSE_CEILING,
            CoreCapabilityOutcome.ALREADY_HELD_BY_CEILING,
            CoreCapabilityOutcome.NOT_HELD,
        ).forEach { outcome ->
            val refused = capabilityNotice("guest", CoreCapabilityIntent.GRANT, receipt.copy(outcome = outcome))
            assertFalse("${outcome} must not report success", refused.applied)
            assertFalse(refused.offerCutOff)
        }
    }

    @Test fun anAppliedEditShowsWhetherTheCoreSignedIt() {
        val signed = capabilityNotice("laptop", CoreCapabilityIntent.GRANT, CoreCapabilityReceipt(
            action = CoreActionKind.TERMINAL, capability = "shell", outcome = CoreCapabilityOutcome.APPLIED,
            signed = true, expiresAt = 1_900_000_000L, ceiling = emptyList(),
        ))
        assertTrue(signed.applied)
        assertEquals("Granted.", signed.title)
        assertTrue(signed.lines.any { it.contains("An owner-signed grant was written and expires at 2030-03-17T17:46:40Z.") })
        assertTrue(signed.lines.any { it.contains("not delivery") })

        val plain = capabilityNotice("browser", CoreCapabilityIntent.GRANT, CoreCapabilityReceipt(
            action = CoreActionKind.FOLDER, capability = "mount", outcome = CoreCapabilityOutcome.APPLIED,
            signed = false, expiresAt = null, ceiling = emptyList(),
        ))
        assertTrue(plain.applied)
        assertTrue(plain.lines.any { it.contains("no owner-signed grant was written") })

        val revoked = capabilityNotice("laptop", CoreCapabilityIntent.REVOKE, CoreCapabilityReceipt(
            action = CoreActionKind.TERMINAL, capability = "shell", outcome = CoreCapabilityOutcome.APPLIED,
            signed = true, expiresAt = null, ceiling = emptyList(),
        ))
        assertTrue(revoked.applied)
        assertEquals("Revoked.", revoked.title)
    }
}
