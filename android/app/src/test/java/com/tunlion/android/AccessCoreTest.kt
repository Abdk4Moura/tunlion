package com.tunlion.android

import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import uniffi.tunlion_core.CoreSession
import uniffi.tunlion_core.OwnerPrompt
import uniffi.tunlion_core.OwnerSignException
import uniffi.tunlion_core.OwnerSigner
import java.io.File
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * The access screens' calls against a real core: the host build of this checkout's tunlion-core, loaded over
 * JNA (CORE_LIB_DIR, as the mockup harness loads it). A phone that made its own mesh, with a software chip key
 * as its owner key, reads its rules and groups and changes them through [AccessCore], and the answers are read
 * by the same [AccessJson] the fixtures are read by.
 */
class AccessCoreTest {
    /** The chip key in software: P-256, signed as the phone's chip signs (SHA256withECDSA, DER). */
    private class SoftChip : OwnerSigner {
        private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val prompts = mutableListOf<String>()
        var cancelNext = false
        val public: ByteArray get() {
            val w = (pair.public as ECPublicKey).w
            fun b32(n: BigInteger) = n.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it }
            return byteArrayOf(if (w.affineY.testBit(0)) 3 else 2) + b32(w.affineX)
        }
        override fun sign(message: ByteArray, prompt: OwnerPrompt): ByteArray {
            prompts += prompt.title
            if (cancelNext) { cancelNext = false; throw OwnerSignException.Cancelled() }
            return Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(message); sign() }
        }
    }

    private lateinit var dir: File
    private lateinit var session: CoreSession
    private val chip = SoftChip()
    private lateinit var access: AccessCore

    @Before fun aPhoneWithItsOwnMeshAndAChipKey() {
        val lib = System.getProperty("jna.library.path").orEmpty()
        assumeTrue("set CORE_LIB_DIR to the host build of tunlion-core (libtunlion_core.so) to run against a real core",
            lib.isNotEmpty() && File(lib, "libtunlion_core.so").isFile)
        dir = Files.createTempDirectory("access-core").toFile()
        session = CoreSession.open(dir.path)
        val pending = session.beginIdentity()
        val words = pending.phrase()
        session.commitIdentity(pending, words)
        session.setOwnerSigner(chip)
        session.ownerKeyEnrol(chip.public, words)
        access = AccessCore { session }
    }

    @After fun cleanUp() { if (::dir.isInitialized) dir.deleteRecursively() }

    private fun groups() = runBlocking { AccessJson.groups(access.groups()) }
    private fun rules() = runBlocking { AccessJson.rules(access.rules()) }
    private fun apply(c: AccessChange) = runBlocking { AccessJson.outcome(access.apply(c)) }
    private fun preview(c: AccessChange) = runBlocking { AccessJson.preview(access.preview(c)) }

    @Test fun theRulesAndGroupsOfARealMeshReadAsTheFixturesDo() {
        val me = runBlocking { AccessJson.devices(access.groups()) }.single()
        assertEquals(64, me.key.length)
        assertEquals(listOf(me.name), groups().first { it.name == "@all" }.members)
        assertTrue(groups().first { it.name == "@default" }.computed)
        assertTrue("a new mesh has no rules", rules().isEmpty())
        val now = runBlocking { AccessJson.now(access.rules()) }
        assertTrue("the core gives its clock: $now", now != null && kotlin.math.abs(now - System.currentTimeMillis() / 1000) < 60)
    }

    @Test fun aGroupAndATimedGrantArePreviewedMadeExtendedAndEnded() {
        val me = runBlocking { AccessJson.devices(access.groups()) }.single().name
        val join = AccessChange.GroupAdd("testers", me)
        assertEquals("$me joins testers", preview(join).sentence)
        assertTrue("previewed, not made", groups().none { it.name == "testers" })
        assertEquals(AccessOutcome.Done, apply(join))
        val testers = groups().single { it.name == "testers" }
        assertEquals(listOf(me), testers.members)
        assertEquals(32, testers.id.length)

        val now = System.currentTimeMillis() / 1000
        val grant = AccessChange.Rule("grant", AccessSelector("group", "testers"), "files", AccessSelector.ALL, now + 3600)
        assertEquals("testers may send files to every device", preview(grant).sentence)
        val signed = chip.prompts.size
        assertEquals(AccessOutcome.Done, apply(grant))
        assertEquals("one fingerprint prompt, naming the change", listOf("testers may send files to every device"), chip.prompts.drop(signed))
        val rule = rules().single()
        assertTrue(rule.counts)
        assertEquals(now + 3600, rule.until)
        assertEquals(listOf(me), rule.whoMatches)
        assertEquals(listOf(rule.name), groups().single { it.name == "testers" }.rules)

        assertEquals(AccessOutcome.Done, apply(AccessChange.Extend(rule.name, now + 7200)))
        val extended = rules().single { it.counts }
        assertEquals(now + 7200, extended.until)

        assertEquals("End: testers may send files to every device", preview(AccessChange.Revoke(extended.name)).sentence)
        assertEquals(AccessOutcome.Done, apply(AccessChange.Revoke(extended.name)))
        assertTrue("ended", rules().none { it.counts })

        assertEquals(AccessOutcome.Done, apply(AccessChange.GroupRemove("testers", me)))
        assertTrue(groups().single { it.name == "testers" }.members.isEmpty())
    }

    @Test fun aCancelledPromptOrAnUnknownNameIsRefusedAndNothingChanges() {
        val now = System.currentTimeMillis() / 1000
        chip.cancelNext = true
        val o = apply(AccessChange.Rule("grant", AccessSelector.ALL, "files", AccessSelector.ALL, now + 3600))
        assertEquals("cancelled", (o as AccessOutcome.Refused).code)
        assertTrue(rules().isEmpty())
        val unknown = apply(AccessChange.GroupAdd("testers", "nobody")) as AccessOutcome.Refused
        assertEquals("nobody is not one of the devices the core lists now. Read the rules again.", unknown.message)
        val gone = apply(AccessChange.Revoke("0".repeat(64))) as AccessOutcome.Refused
        assertEquals("usage", gone.code)
    }
}
