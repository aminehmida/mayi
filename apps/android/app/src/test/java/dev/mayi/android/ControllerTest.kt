package dev.mayi.android

import dev.mayi.ffi.AclRecord
import dev.mayi.ffi.ApprovalChoice
import dev.mayi.ffi.KeyException
import dev.mayi.ffi.JoinInvitation
import dev.mayi.ffi.KeyStore
import dev.mayi.ffi.NoticeInfo
import dev.mayi.ffi.RequestInfo
import dev.mayi.ffi.joinVault
import java.io.File
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The Kotlin side against the real Rust core, on this machine's JVM: the key
 * encodings, the controller, and requests from the real `mayi` CLI. What is
 * not covered here is everything that needs Android itself: the Keystore,
 * the fingerprint prompt, the service and the screens.
 */
class ControllerTest {
    /** The same JCA calls as the Android Keystore backend, with keys in memory. */
    class TestKeys : KeyStore {
        private val generator = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        private val device = generator.generateKeyPair()
        private val biometric = generator.generateKeyPair()
        @Volatile var allowBiometric = true
        val prompts = mutableListOf<String>()

        override fun devicePublic() = P256.encode(device.public)
        override fun biometricPublic() = P256.encode(biometric.public)
        override fun deviceEcdh(peerPublic: ByteArray) = P256.agree(device.private, peerPublic)
        override fun cancelBiometric() {}

        override fun biometricEcdh(peerPublics: List<ByteArray>, prompt: String): List<ByteArray> {
            synchronized(prompts) { prompts.add(prompt) }
            if (!allowBiometric) throw KeyException.Denied()
            return peerPublics.map { P256.agree(biometric.private, it) }
        }
    }

    private class Result(val status: Int, val out: String, val err: String)

    private val everything = AclRecord(all = true, tags = emptyList(), secrets = emptyList())

    private val dir: File = Files.createTempDirectory("mayi").toFile()

    /** Runs the real requester CLI as another machine with its own config. */
    private fun mayi(vararg args: String): Result {
        val process = ProcessBuilder(listOf(System.getenv("MAYI_CLI")) + args).apply {
            environment()["MAYI_CONFIG"] = File(dir, "requester.json").path
            environment()["HOME"] = File(dir, "nohome").path
            environment()["MAYI_SESSION"] = "kotlin-test"
            redirectInput(ProcessBuilder.Redirect.from(File("/dev/null")))
        }.start()
        val out = process.inputStream.bufferedReader().readText()
        val err = process.errorStream.bufferedReader().readText()
        assertTrue(process.waitFor(30, TimeUnit.SECONDS))
        return Result(process.exitValue(), out, err)
    }

    private fun eventually(what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + 10_000
        while (!condition()) {
            check(System.currentTimeMillis() < deadline) { "timed out waiting for: $what" }
            Thread.sleep(20)
        }
    }

    private fun phone(keys: TestKeys, name: String = "phone"): Pair<MayiController, UShort> {
        val controller = MayiController()
        controller.open(File(dir, "$name.db").path, name, keys)
        return controller to controller.listen(0u, listOf("127.0.0.1"))
    }

    @Test
    fun keyEncodingsMatchTheCore() {
        val keys = TestKeys()
        assertEquals(65, keys.devicePublic().size)
        // Reopening unwraps the vault key through ECDH done on this side.
        val path = File(dir, "reopen.db").path
        MayiController().apply { open(path, "a", keys); assertNull(saveSecret("L4", 4u, mapOf("value" to "x"), emptyList(), 60u)) }
        val reopened = MayiController().apply { open(path, "a", keys) }
        assertEquals(listOf("L4"), reopened.state.secrets.map { it.name })
        assertTrue(runCatching { MayiController().open(path, "b", TestKeys()) }.isFailure)
    }

    @Test
    fun aVaultThatDidNotOpenIsNotEmpty() {
        val controller = MayiController()
        assertEquals("nothing is known before it opens", MayiController.VaultStatus.Opening, controller.state.vault)
        assertFalse(controller.vaultIsEmpty)

        // A damaged file: the screens say so, and offer nothing that would set it aside.
        val broken = File(dir, "broken.db").apply { writeText("not a vault") }
        assertTrue(runCatching { controller.open(broken.path, "phone", TestKeys(), 0u) }.isFailure)
        val failed = controller.state.vault as MayiController.VaultStatus.Failed
        assertTrue(failed.reason, whyNotOpened(failed.reason).startsWith("The vault file on this phone could not be read."))
        assertFalse("a vault that did not open is not empty", controller.vaultIsEmpty)
        assertNull("nothing was listened on", controller.state.unreachable)
        assertEquals("not a vault", broken.readText())

        // Another vault, which this phone's keys do not open.
        val other = File(dir, "other.db").path
        MayiController().open(other, "other", TestKeys())
        val stranger = MayiController()
        assertTrue(runCatching { stranger.open(other, "phone", TestKeys()) }.isFailure)
        val reason = (stranger.state.vault as MayiController.VaultStatus.Failed).reason
        assertTrue(reason, whyNotOpened(reason).contains("secure hardware did not unlock it"))
        assertFalse(stranger.vaultIsEmpty)
    }

    @Test
    fun tryingAgainOpensAVaultThatFailedTo() {
        val keys = TestKeys()
        var keystoreReady = false
        val provider = { if (keystoreReady) keys else throw IllegalStateException("Keystore: not ready") }
        val controller = MayiController()
        val path = File(dir, "retry.db").path
        assertTrue(runCatching { controller.open(path, "phone", provider) }.isFailure)
        assertEquals(MayiController.VaultStatus.Failed("Keystore: not ready"), controller.state.vault)
        assertFalse(controller.vaultIsEmpty)

        keystoreReady = true
        controller.open(path, "phone", provider)
        assertEquals(MayiController.VaultStatus.Open, controller.state.vault)
        assertTrue("a new vault, open and empty", controller.vaultIsEmpty)
        assertNull(controller.saveSecret("TOKEN", 3u, mapOf("value" to "abc"), emptyList(), 900u))
        assertFalse(controller.vaultIsEmpty)
    }

    @Test
    fun aPortInUseLeavesTheVaultOpen() {
        val keys = TestKeys()
        val path = File(dir, "port.db").path
        val taken = java.net.ServerSocket(0, 50, java.net.InetAddress.getByName("0.0.0.0"))
        val port = taken.localPort.toUShort()
        val controller = MayiController()
        controller.open(path, "phone", keys, port)
        assertEquals(MayiController.VaultStatus.Open, controller.state.vault)
        val reason = controller.state.unreachable
        assertTrue("$reason", reason != null && "already in use" in reason)

        // Once the port is free, trying again listens on it.
        taken.close()
        controller.open(path, "phone", keys, port)
        assertNull(controller.state.unreachable)
        assertEquals(MayiController.VaultStatus.Open, controller.state.vault)
    }

    @Test
    fun aPairedMachineIsServedAtEveryLevel() {
        val keys = TestKeys()
        val (controller, _) = phone(keys)
        for (level in 1..4) {
            assertNull(controller.saveSecret("L$level", level.toUByte(), mapOf("value" to "secret-$level"), emptyList(), 600u))
        }
        val token = controller.device!!.startPairing(listOf("127.0.0.1"), 60u, everything)
        assertEquals("Paired with phone as vm.\n", mayi("pair", token, "--name", "vm").out)
        eventually("the machine to be listed") { controller.state.machines.map { it.name } == listOf("vm") }

        // Level 1 from another machine is raised to a notice.
        val one = mayi("run", "-s", "L1", "-r", "kotlin", "--", "sh", "-c", "echo \$L1")
        assertEquals("[masked]\n", one.out)
        eventually("the notice to end") { controller.state.notices.singleOrNull()?.ended == true }
        assertEquals(listOf("L1"), controller.state.notices.single().notice.secrets)
        controller.dismiss(controller.state.notices.single().notice.runId)
        eventually("the request to be logged") {
            controller.state.log.any { it.event == "request" && it.remote && it.requester.startsWith("vm (") }
        }

        // Level 3 waits for an answer from the screen.
        val answerer = Thread {
            eventually("a prompt") { controller.state.pending.size == 1 }
            val prompt = controller.state.pending[0]
            // The program as the requester found it, by its full path.
            assertEquals("/bin/sh -c 'echo \$L3'", prompt.request.command)
            assertTrue(prompt.request.remote)
            controller.answer(prompt.runId, ApprovalChoice.ONCE)
        }.apply { start() }
        assertEquals("[masked]\n", mayi("run", "-s", "L3", "-r", "kotlin", "--", "sh", "-c", "echo \$L3").out)
        answerer.join()
        assertTrue(controller.state.pending.isEmpty())

        // Level 4 is asked about on the screen as level 3 is, with one way to
        // allow, and only then goes through the biometric key.
        val asked = mutableListOf<dev.mayi.ffi.PromptInfo>()
        fun answerNext(choice: ApprovalChoice) = Thread {
            eventually("a level 4 prompt") { controller.state.pending.size == 1 }
            val prompt = controller.state.pending[0]
            synchronized(asked) { asked.add(prompt) }
            controller.answer(prompt.runId, choice)
        }.apply { start() }
        var answering = answerNext(ApprovalChoice.DENY)
        assertEquals(77, mayi("run", "-s", "L4", "-r", "kotlin", "--", "true").status)
        answering.join()
        assertTrue("denied on the screen: no fingerprint asked", keys.prompts.isEmpty())
        keys.allowBiometric = false
        answering = answerNext(ApprovalChoice.ONCE)
        assertEquals(77, mayi("run", "-s", "L4", "-r", "kotlin", "--", "true").status)
        answering.join()
        keys.allowBiometric = true
        answering = answerNext(ApprovalChoice.SESSION_ANY)
        assertEquals("8\n", mayi("run", "-s", "L4", "-r", "kotlin", "--", "sh", "-c", "echo \${#L4}").out)
        answering.join()
        assertEquals(listOf("Unlock L4 for the command you allowed", "Unlock L4 for the command you allowed"), keys.prompts)
        synchronized(asked) {
            assertEquals(3, asked.size)
            assertTrue("the whole card, leading to the fingerprint", asked.all { it.needsFingerprint && it.request.reason == "kotlin" })
        }
        // Allowing for the session granted nothing beyond the fingerprint's
        // own few minutes for that command: another command is asked again.
        answering = answerNext(ApprovalChoice.DENY)
        assertEquals(77, mayi("run", "-s", "L4", "-r", "kotlin", "--", "true").status)
        answering.join()
        assertEquals(4, synchronized(asked) { asked.size })
        assertTrue(controller.state.pending.isEmpty())

        // Nobody answers: denied when the requester gives up.
        val ignored = mayi("run", "-s", "L3", "-r", "kotlin", "--timeout", "1", "--", "true")
        assertEquals(75, ignored.status)
        eventually("the prompt to be withdrawn") { controller.state.pending.isEmpty() }

        // Revoking lists the secrets it was given, to rotate, and flags them.
        assertEquals(listOf("L1", "L3", "L4"), controller.revokeMachine(controller.state.machines[0].id).getOrThrow())
        val note = controller.state.secrets.first { it.name == "L3" }.rotate.single()
        assertEquals("vm" to "revoked", note.who to note.why)
        assertTrue("never given", controller.state.secrets.first { it.name == "L2" }.rotate.isEmpty())
        assertFalse(mayi("list").status == 0)
    }

    @Test
    fun aNoticeStaysUntilDismissedAndItsStopStopsTheCommand() {
        val (phone, _) = phone(TestKeys())
        assertNull(phone.saveSecret("L2", 2u, mapOf("value" to "two"), emptyList(), 600u))
        val token = phone.device!!.startPairing(listOf("127.0.0.1"), 60u, everything)
        mayi("pair", token, "--name", "vm")

        // A short command: its notice says how it ended, and stays until dismissed.
        assertEquals(3, mayi("run", "-s", "L2", "-r", "kotlin", "--", "sh", "-c", "exit 3").status)
        eventually("the notice to end") { phone.state.notices.singleOrNull()?.ended == true }
        val ended = phone.state.notices.single()
        assertEquals(listOf("L2"), ended.notice.secrets)
        assertEquals(3, ended.exitCode)
        assertTrue(ended.done)
        assertFalse(ended.stopped)
        Thread.sleep(500)
        assertEquals("still listed", listOf(ended), phone.state.notices)
        // Too late to stop: nothing is marked stopped.
        assertFalse(phone.stop(ended.notice.runId))
        assertFalse(phone.state.notices.single().stopped)
        phone.dismiss(ended.notice.runId)
        assertTrue(phone.state.notices.isEmpty())

        // A long command, stopped from its notice.
        var stopped: Result? = null
        val runner = Thread { stopped = mayi("run", "-s", "L2", "-r", "kotlin", "--", "sleep", "20") }.apply { start() }
        eventually("a running command's notice") { phone.state.notices.size == 1 }
        val live = phone.state.notices.single()
        assertFalse(live.done)
        assertTrue(phone.stop(live.notice.runId))
        assertTrue(phone.state.notices.single().stopped)
        runner.join(10_000)
        assertFalse("killed well before its 20 seconds", runner.isAlive)
        val killed = checkNotNull(stopped)
        assertEquals(143, killed.status)
        assertTrue(killed.err, killed.err.contains("stopped by the user"))
        eventually("the stopped command to end") { phone.state.notices.single().ended }
        assertTrue(phone.state.notices.single().stopped)
        assertTrue(phone.state.log.any { it.event == "stop" })
        assertFalse("stopped once only", phone.stop(live.notice.runId))
        phone.dismiss(live.notice.runId)
        assertTrue(phone.state.notices.isEmpty())
    }

    @Test
    fun endedNoticesAreKeptNewestFirstUpToALimit() {
        val controller = MayiController(endedNoticesKept = 2)
        fun notice(id: Int) = NoticeInfo(
            id.toULong(),
            RequestInfo("gh pr list", null, emptyList(), "/", "kotlin", "agent", "s", "vm", "vm (abcd)", true),
            listOf("GH_TOKEN"),
        )
        fun listed() = controller.state.notices.map { it.notice.runId.toInt() }
        for (id in 1..4) controller.notify(notice(id))
        assertEquals("newest first", listOf(4, 3, 2, 1), listed())

        controller.finished(1u, 0)
        controller.finished(2u, null)
        assertEquals(listOf(4, 3, 2, 1), listed())
        assertEquals(null, controller.state.notices.first { it.notice.runId == 2uL }.exitCode)
        // A third ended notice drops the oldest ended one; running ones stay.
        controller.finished(3u, 1)
        assertEquals(listOf(4, 3, 2), listed())
        assertEquals(1, controller.state.notices.first { it.notice.runId == 3uL }.exitCode)
        controller.notify(notice(5))
        assertEquals(listOf(5, 4, 3, 2), listed())

        // Without the vault nothing can be stopped, and nothing says it was.
        assertFalse(controller.stop(4u))
        assertFalse(controller.state.notices.first { it.notice.runId == 4uL }.done)

        controller.dismiss(3u)
        controller.dismiss(42u)
        assertEquals(listOf(5, 4, 2), listed())
    }

    @Test
    fun aLoginKeepsItsWebsitesAndNeverReachesACommand() {
        val (controller, _) = phone(TestKeys())
        assertNull(
            controller.saveSecret(
                "github", 3u, mapOf("username" to "amine", "password" to "pw", "totp" to "JBSWY3DPEHPK3PXP"),
                emptyList(), 600u, login = true, sites = listOf("https://GitHub.com/login"),
            ),
        )
        val saved = controller.state.secrets.single()
        assertTrue(saved.login)
        assertEquals(listOf("github.com"), saved.sites)
        assertTrue(controller.saveSecret("bad", 3u, mapOf("password" to "pw"), emptyList(), 0u, login = true)!!.contains("website"))

        val token = controller.device!!.startPairing(listOf("127.0.0.1"), 60u, everything)
        mayi("pair", token, "--name", "vm")
        val listed = mayi("list").out
        assertTrue(listed, listed.contains("github\tlevel 3\tpassword,totp,username\tlogin for github.com"))
        val run = mayi("run", "-s", "P=github/password", "-r", "read it", "--", "true")
        assertEquals(64, run.status)
        assertTrue(run.err, run.err.contains("github is a login"))
        assertTrue("refused before any prompt", controller.state.pending.isEmpty())
    }

    @Test
    fun thePhoneAddsANewDeviceThatShowsACode() {
        val phoneKeys = TestKeys()
        val (phone, _) = phone(phoneKeys)
        assertNull(phone.saveSecret("L4", 4u, mapOf("value" to "four"), emptyList(), 60u))

        // What a new Mac's setup window does.
        val join = JoinInvitation.open(listOf("127.0.0.1"), 60u)
        val code = join.token()
        assertTrue(code.startsWith("mayij1."))
        val macKeys = TestKeys()
        val macPath = File(dir, "mac.db").path
        var failure: Throwable? = null
        val waiter = Thread { runCatching { join.wait(macPath, "mac", macKeys) }.onFailure { failure = it } }.apply { start() }

        assertTrue("an invitation is not a code", phone.addDevice("mayid1.AAAA").isFailure)
        assertEquals("mac", phone.addDevice(code).getOrThrow())
        waiter.join(10_000)
        assertNull(failure)
        assertEquals(listOf("Add mac as a device of this vault"), phoneKeys.prompts)
        assertEquals(setOf("mac", "phone"), phone.state.devices.map { it.name }.toSet())

        val mac = MayiController().apply { open(macPath, "mac", macKeys) }
        assertEquals(listOf("L4"), mac.state.secrets.map { it.name })
    }

    @Test
    fun devicesThatRemovedEachOtherReconnect() {
        val (mac, _) = phone(TestKeys(), "mac")
        assertNull(mac.saveSecret("OLD", 1u, mapOf("value" to "o"), emptyList(), 60u))
        val keys = TestKeys()
        joinVault(File(dir, "phone.db").path, "phone", keys, mac.device!!.startEnrolment(listOf("127.0.0.1"), 60u))
        val (phone, _) = phone(keys)
        mac.removeDevice(phone.state.devices.first { it.thisDevice }.id).getOrThrow()
        phone.removeDevice(mac.state.devices.first { it.thisDevice }.id).getOrThrow()
        assertNull(phone.saveSecret("P", 4u, mapOf("value" to "p"), emptyList(), 60u))

        assertTrue("nothing prepared", phone.finishJoin().isFailure)
        val join = phone.prepareJoin(mac.device!!.startEnrolment(listOf("127.0.0.1"), 60u)).getOrThrow()
        assertTrue(join.sameVault())
        assertEquals(listOf("1 secret added to mac: P"), join.lines())
        assertEquals("no restart", false, phone.finishJoin().getOrThrow())
        assertEquals(listOf("OLD", "P"), phone.state.secrets.map { it.name })
        eventually("the Mac to have it") { mac.state.secrets.map { it.name } == listOf("OLD", "P") }
    }

    @Test
    fun thePhoneManagesTheVaultAsTheMacDoes() {
        val keys = TestKeys()
        val (phone, _) = phone(keys)
        assertTrue("a new vault is empty", phone.vaultIsEmpty)

        // Editing rules keeps the value.
        assertNull(phone.saveSecret("TOKEN", 3u, mapOf("value" to "abc"), emptyList(), 900u))
        assertNull(phone.updateRules("TOKEN", listOf("gh *"), 60u, emptyList()))
        val edited = phone.state.secrets.single()
        assertEquals(listOf("gh *"), edited.allow)
        assertEquals(60uL, edited.maxGrantSecs)
        assertTrue(!phone.vaultIsEmpty)
        assertEquals("only on this phone", 1u, edited.copies)

        // Its owner can see the value; that is logged, without the value.
        assertEquals("abc", phone.reveal("TOKEN").getOrThrow().fields.single().value)
        assertEquals("view", phone.state.log.last().event)

        // Pairing a machine from the phone.
        val token = phone.startPairing(60u, everything).getOrThrow()
        assertEquals("Paired with phone as vm.\n", mayi("pair", token, "--name", "vm").out)
        eventually("the pairing to show") { phone.state.lastPaired == "vm" }

        // Inviting a device from the phone: it scans or pastes the invitation.
        val invitation = phone.startEnrolment(60u).getOrThrow()
        val otherKeys = TestKeys()
        joinVault(File(dir, "other.db").path, "other phone", otherKeys, invitation)
        eventually("the device to show") { phone.state.lastDeviceAdded == "other phone" }
        eventually("a second copy") { phone.state.secrets.single().copies == 2u }

        // A recovery key, and removing a device with the secrets to rotate.
        assertTrue(phone.createRecoveryKey().getOrThrow().startsWith("mayi-recovery1."))
        val other = phone.state.devices.first { it.name == "other phone" }
        assertEquals(listOf("TOKEN"), phone.removeDevice(other.id).getOrThrow())
        assertTrue(phone.state.devices.first { it.name == "other phone" }.removed)
        assertEquals("one copy again", 1u, phone.state.secrets.single().copies)

        // The removed device may still know the value: the secret says so
        // until it is replaced, or its owner dismisses the note.
        val note = phone.state.secrets.single().rotate.single()
        assertEquals("other phone", note.who)
        assertEquals("removed", note.why)
        assertNull(phone.dismissRotation("TOKEN"))
        assertTrue(phone.state.secrets.single().rotate.isEmpty())
    }

    @Test
    fun tagsAreKeptWithTheRules() {
        val (phone, _) = phone(TestKeys())
        assertNull(phone.saveSecret("TOKEN", 3u, mapOf("value" to "abc"), emptyList(), 900u, tags = listOf(" work ", "", "CI", "Work")))
        assertEquals(listOf("CI", "work"), phone.state.secrets.single().tags)
        // Changing only the rules retags it, and no tags is fine.
        assertNull(phone.updateRules("TOKEN", emptyList(), 900u, emptyList(), listOf("personal")))
        assertEquals(listOf("personal"), phone.state.secrets.single().tags)
        assertNull(phone.updateRules("TOKEN", emptyList(), 900u, emptyList()))
        assertTrue(phone.state.secrets.single().tags.isEmpty())
        assertEquals("abc", phone.reveal("TOKEN").getOrThrow().fields.single().value)
    }

    @Test
    fun aNewRecoveryKeyReplacesTheListedOne() {
        val (phone, _) = phone(TestKeys())
        assertTrue(phone.state.devices.none { it.recovery })
        phone.createRecoveryKey().getOrThrow()
        val first = phone.state.devices.single { it.recovery && !it.removed }
        // Devices offers "Replace recovery key" from here on, and confirms first.
        phone.createRecoveryKey().getOrThrow()
        val second = phone.state.devices.single { it.recovery && !it.removed }
        assertTrue(first.id != second.id)
        assertTrue(phone.state.devices.single { it.id == first.id }.removed)
    }

    @Test
    fun aNewSecretCannotTakeAStoredName() {
        val (phone, _) = phone(TestKeys())
        assertNull(phone.saveSecret("TOKEN", 3u, mapOf("value" to "abc"), emptyList(), 900u))
        assertNull(phone.saveSecret("github", 3u, mapOf("password" to "pw"), emptyList(), 900u, login = true, sites = listOf("github.com")))
        val stored = phone.state.secrets
        assertEquals("A secret called TOKEN already exists. Edit it instead.", nameInUse(stored, " TOKEN "))
        assertEquals("A login called github already exists. Edit it instead.", nameInUse(stored, "github"))
        assertNull("names are case-sensitive", nameInUse(stored, "token"))
        assertNull(nameInUse(stored, "NEW_TOKEN"))
    }

    @Test
    fun aMachineUsesOnlyWhatItsAclAllows() {
        val (phone, _) = phone(TestKeys())
        assertNull(phone.saveSecret("CI_TOKEN", 1u, mapOf("value" to "ci-token-value"), emptyList(), 0u, tags = listOf("ci")))
        assertNull(phone.saveSecret("PROD_DB", 3u, mapOf("value" to "prod-db-value"), emptyList(), 0u))
        val token = phone.startPairing(60u, AclRecord(all = false, tags = listOf("ci"), secrets = emptyList())).getOrThrow()
        mayi("pair", token, "--name", "vm")
        eventually("the machine to be listed") { phone.state.machines.map { it.name } == listOf("vm") }
        val machine = phone.state.machines.single()
        assertEquals(listOf("ci"), machine.acl.tags)

        // It sees and uses only what its ACL allows; the rest is refused
        // without asking, and logged.
        assertTrue(mayi("list").out.startsWith("CI_TOKEN\t"))
        assertFalse(mayi("list").out.contains("PROD_DB"))
        assertEquals("[masked]\n", mayi("run", "-s", "CI_TOKEN", "-r", "kotlin", "--", "sh", "-c", "echo \$CI_TOKEN").out)
        val refused = mayi("run", "-s", "PROD_DB", "-r", "kotlin", "--", "true")
        assertEquals(77, refused.status)
        assertTrue(refused.err, refused.err.contains("PROD_DB is not in this machine's ACL"))
        assertTrue("nobody was asked", phone.state.pending.isEmpty())
        eventually("the refusal to be logged") { phone.state.log.any { it.outcome == "denied: PROD_DB is not in this machine's ACL" } }

        // The editor says who could use a secret with these tags.
        assertEquals(listOf("vm"), phone.usableBy("NEW", listOf("CI")))
        assertTrue(phone.usableBy("PROD_DB", emptyList()).isEmpty())

        // Changing the ACL takes effect at once.
        assertNull(phone.setMachineAcl(machine.id, AclRecord(all = false, tags = emptyList(), secrets = listOf("PROD_DB"))))
        assertEquals(listOf("PROD_DB"), phone.state.machines.single().acl.secrets)
        assertTrue(mayi("list").out.startsWith("PROD_DB\t"))
        assertEquals(77, mayi("run", "-s", "CI_TOKEN", "-r", "kotlin", "--", "true").status)
    }

    @Test
    fun aPhoneJoinsAnotherDevicesVault() {
        val macKeys = TestKeys()
        val (mac, _) = phone(macKeys, "mac")
        assertNull(mac.saveSecret("FROM_MAC", 4u, mapOf("value" to "m"), emptyList(), 60u))
        val token = mac.device!!.startEnrolment(listOf("127.0.0.1"), 60u)

        val phoneKeys = TestKeys()
        joinVault(File(dir, "phone.db").path, "phone", phoneKeys, token)
        assertEquals(listOf("Add phone as a device of this vault"), macKeys.prompts)
        val (phone, _) = phone(phoneKeys)
        assertEquals(listOf("FROM_MAC"), phone.state.secrets.map { it.name })
        assertEquals(listOf("mac", "phone"), phone.state.devices.map { it.name })

        assertNull(phone.saveSecret("FROM_PHONE", 1u, mapOf("value" to "p"), emptyList(), 60u))
        phone.sync()
        assertEquals("mac: up to date", phone.state.syncStatus)
        eventually("the Mac to learn the phone's secret") { mac.state.secrets.any { it.name == "FROM_PHONE" } }
    }

    @Test
    fun twoFactorCodesComeFromTheKeyNotTheScreen() {
        val code = dev.mayi.ffi.twoFactorCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        assertEquals(6, code.code.length)
        assertTrue(code.validSecs in 1uL..30uL)
        assertTrue(runCatching { dev.mayi.ffi.twoFactorCode("not a key!") }.isFailure)
    }
}
