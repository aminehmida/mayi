package dev.mayi.android

import dev.mayi.ffi.AclRecord
import dev.mayi.ffi.ApprovalChoice
import dev.mayi.ffi.AuditRecord
import dev.mayi.ffi.AwsAccountRecord
import dev.mayi.ffi.AwsProfileRecord
import dev.mayi.ffi.AwsSession
import dev.mayi.ffi.AwsSignInFlow
import dev.mayi.ffi.AwsSignInNeededInfo
import dev.mayi.ffi.DeviceInfo
import dev.mayi.ffi.KeyStore
import dev.mayi.ffi.MachineRecord
import dev.mayi.ffi.MayiException
import dev.mayi.ffi.NoticeInfo
import dev.mayi.ffi.PromptInfo
import dev.mayi.ffi.RevealedSecret
import dev.mayi.ffi.SecretRecord
import dev.mayi.ffi.UiDelegate
import dev.mayi.ffi.VaultDevice
import dev.mayi.ffi.VaultJoin
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Everything the screens show, and the answers they give back to the Rust
 * core. Free of Android classes so it can be tested on a desktop JVM against
 * the real core.
 */
class MayiController(
    /**
     * A prompt nobody answers is denied after this long. The requester
     * usually gives up first, which takes the prompt down.
     */
    private val approvalTimeoutMs: Long = 3_600_000,
    /**
     * How many notices of ended commands stay listed until dismissed. Only
     * the newest: an agent may use a level 2 secret many times while the
     * phone is in a pocket, and Activity keeps every use anyway.
     */
    private val endedNoticesKept: Int = 10,
    /** Whether the owner is using the phone right now. */
    private val userActive: () -> Boolean = { false },
    /** A machine just connected. */
    private val onIncoming: () -> Unit = {},
) : UiDelegate {
    /**
     * Secrets released without asking (level 2), with a Stop while the
     * command runs. Once it ended or was stopped, it stays until dismissed.
     */
    data class ActiveNotice(
        val notice: NoticeInfo,
        val ended: Boolean = false,
        val stopped: Boolean = false,
        /** How the command exited, once it ended, if the requester said. */
        val exitCode: Int? = null,
    ) {
        /** Nothing left to stop: only Dismiss. */
        val done: Boolean get() = ended || stopped
    }

    data class State(
        val pending: List<PromptInfo> = emptyList(),
        /** Requests waiting while the owner signs in to AWS again. */
        val signIns: List<AwsSignInNeededInfo> = emptyList(),
        val notices: List<ActiveNotice> = emptyList(),
        val secrets: List<SecretRecord> = emptyList(),
        val devices: List<DeviceInfo> = emptyList(),
        val machines: List<MachineRecord> = emptyList(),
        val log: List<AuditRecord> = emptyList(),
        val syncStatus: String? = null,
        /** The machine that most recently finished pairing. */
        val lastPaired: String? = null,
        /** The device that most recently joined. */
        val lastDeviceAdded: String? = null,
        /** Whether the vault opened. Until it has, the lists above say nothing about it. */
        val vault: VaultStatus = VaultStatus.Opening,
        /**
         * Why other devices and machines cannot reach this phone, if it could
         * not listen for them. The vault works all the same.
         */
        val unreachable: String? = null,
    )

    sealed interface VaultStatus {
        data object Opening : VaultStatus

        /** Open, and its lists read at least once. */
        data object Open : VaultStatus

        data class Failed(val reason: String) : VaultStatus
    }

    @Volatile
    var state = State()
        private set

    @Volatile
    var device: VaultDevice? = null
        private set

    private val listeners = CopyOnWriteArrayList<(State) -> Unit>()
    private val answers = ConcurrentHashMap<ULong, CompletableFuture<ApprovalChoice>>()
    private val signInAnswers = ConcurrentHashMap<ULong, CompletableFuture<Boolean>>()
    private val timer = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "mayi-timer").apply { isDaemon = true } }

    fun observe(listener: (State) -> Unit) = listeners.add(listener)

    fun unobserve(listener: (State) -> Unit) = listeners.remove(listener)

    @Synchronized
    private fun update(change: (State) -> State) {
        state = change(state)
        listeners.forEach { it(state) }
    }

    /** Opens the vault at [vaultPath], creating it on first run; see the other [open]. */
    @Throws(MayiException::class)
    fun open(vaultPath: String, deviceName: String, keys: KeyStore, port: UShort? = null) =
        open(vaultPath, deviceName, { keys }, port)

    /**
     * Opens the vault at [vaultPath], creating it on first run, then listens
     * on [port], if given. [State.vault] says whether it opened; if it did
     * not, this also throws. A port it cannot listen on leaves the vault open
     * and is [State.unreachable] instead. Calling it again tries again what
     * failed.
     */
    fun open(vaultPath: String, deviceName: String, keys: () -> KeyStore, port: UShort? = null) {
        if (state.vault != VaultStatus.Open) {
            update { it.copy(vault = VaultStatus.Opening) }
            try {
                load(device ?: VaultDevice.open(vaultPath, deviceName, keys(), this).also { device = it })
            } catch (e: Exception) {
                update { it.copy(vault = VaultStatus.Failed(describe(e))) }
                throw e
            }
        }
        if (port != null) {
            val problem = try {
                listen(port)
                null
            } catch (e: Exception) {
                describe(e)
            }
            update { it.copy(unreachable = problem) }
        }
    }

    /** Starts accepting paired machines and other devices; returns the port. */
    @Throws(MayiException::class)
    fun listen(port: UShort, addresses: List<String> = emptyList()): UShort =
        checkNotNull(device) { "the vault is not open" }.serveRemote(port, addresses)

    /** Publishes where this phone is again; returns whether that changed. */
    fun republish(): Boolean = runCatching { device?.republish() ?: false }.getOrDefault(false)

    // --- Called by the core, on its own threads ------------------------------

    override fun approve(prompt: PromptInfo): ApprovalChoice {
        val answer = CompletableFuture<ApprovalChoice>()
        answers[prompt.runId] = answer
        update { it.copy(pending = it.pending + prompt) }
        try {
            return answer.get(approvalTimeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            return ApprovalChoice.DENY
        } finally {
            answers.remove(prompt.runId)
            update { s -> s.copy(pending = s.pending.filter { it.runId != prompt.runId }) }
        }
    }

    override fun withdraw(runId: ULong) {
        answers[runId]?.complete(ApprovalChoice.DENY)
        signInAnswers[runId]?.complete(false)
    }

    override fun notify(notice: NoticeInfo) {
        // Newest first, so a command that may still need stopping is on top.
        update { it.copy(notices = kept(listOf(ActiveNotice(notice)) + it.notices)) }
    }

    override fun finished(runId: ULong, exitCode: Int?) {
        update { s ->
            s.copy(notices = kept(s.notices.map { if (it.notice.runId == runId) it.copy(ended = true, exitCode = exitCode) else it }))
        }
    }

    /** Drops the oldest ended notices past [endedNoticesKept]; a running command's is never dropped. */
    private fun kept(notices: List<ActiveNotice>): List<ActiveNotice> {
        var done = 0
        return notices.filter { !it.done || ++done <= endedNoticesKept }
    }

    override fun paired(name: String, id: String) {
        update { it.copy(lastPaired = name) }
        refresh()
    }

    override fun deviceAdded(name: String) {
        update { it.copy(lastDeviceAdded = name) }
        refresh()
    }

    override fun synced(changed: ULong) = refresh()

    override fun logged() = refresh()

    override fun userActive(): Boolean = userActive.invoke()

    override fun incoming() = onIncoming()

    /**
     * An AWS sign-in ended while a request needed it: shows it on the
     * Requests tab and waits while the owner signs in again
     * ([beginAwsSignIn], [finishAwsSignIn], [renewAwsSignIn]), then
     * [answerSignIn]. The request carries on if they did.
     */
    override fun signInNeeded(needed: AwsSignInNeededInfo): Boolean {
        val answer = CompletableFuture<Boolean>()
        signInAnswers[needed.runId] = answer
        update { it.copy(signIns = it.signIns + needed) }
        try {
            return answer.get(approvalTimeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: TimeoutException) {
            return false
        } finally {
            signInAnswers.remove(needed.runId)
            update { s -> s.copy(signIns = s.signIns.filter { it.runId != needed.runId }) }
            timer.schedule({ refresh() }, 300, TimeUnit.MILLISECONDS)
        }
    }

    // --- Called by the screens ------------------------------------------------

    fun answer(runId: ULong, choice: ApprovalChoice) {
        answers[runId]?.complete(choice)
    }

    /** The owner signed in to AWS again for a waiting request, or gave up. */
    fun answerSignIn(runId: ULong, signedIn: Boolean) {
        signInAnswers[runId]?.complete(signedIn)
    }

    // --- AWS sign-ins: each blocks on the network, so call off the main thread

    private fun <T> network(action: () -> T): Result<T> = try {
        Result.success(action())
    } catch (e: MayiException) {
        Result.failure(IllegalStateException(describe(e)))
    }

    /** Starts signing in to an AWS portal: open [AwsSignInFlow.verificationUrl] in the browser. */
    fun beginAwsSignIn(startUrl: String, region: String): Result<AwsSignInFlow> =
        network { AwsSignInFlow.start(startUrl.trim(), region.trim()) }

    /** Waits until the owner allows the sign-in in the browser. */
    fun finishAwsSignIn(flow: AwsSignInFlow): Result<AwsSession> = network { flow.`wait`() }

    /** The accounts and roles a new sign-in reaches. */
    fun awsAccounts(session: AwsSession): Result<List<AwsAccountRecord>> = network { session.accounts() }

    /** The accounts and roles a saved sign-in reaches, to add profiles. */
    fun awsAccounts(name: String): Result<List<AwsAccountRecord>> =
        result { it.awsAccounts(name) }

    /** Saves a new AWS sign-in offering [profiles]. Returns an error message on failure. */
    fun saveAwsSignIn(name: String, session: AwsSession, profiles: List<AwsProfileRecord>, tags: List<String>): String? =
        attempt { it.putAwsSignIn(name.trim(), session, profiles, tags) }

    /** Keeps the new session after signing in to a saved sign-in again. */
    fun renewAwsSignIn(name: String, session: AwsSession): String? = attempt { it.renewAwsSignIn(name, session) }

    /** Changes a sign-in's profiles: adding one or lowering a level asks for a fingerprint. */
    fun updateAwsProfiles(name: String, profiles: List<AwsProfileRecord>): String? =
        attempt { it.updateAwsProfiles(name, profiles) }

    /**
     * A secret's values, for its owner to see. Confirm they are present first;
     * a level 4 secret asks for a fingerprint itself. Blocks. Logged as viewed.
     */
    fun reveal(name: String): Result<RevealedSecret> =
        runCatching { checkNotNull(device) { "the vault is not open" }.revealSecret(name, "Show $name") }
            .also { refresh() }

    /**
     * Kills the command of a released run and revokes its session. Returns
     * false, and marks nothing, if the run is unknown or already finished.
     */
    fun stop(runId: ULong): Boolean {
        if (device?.stop(runId) != true) return false
        update { s -> s.copy(notices = kept(s.notices.map { if (it.notice.runId == runId) it.copy(stopped = true) else it })) }
        return true
    }

    fun dismiss(runId: ULong) {
        update { s -> s.copy(notices = s.notices.filter { it.notice.runId != runId }) }
    }

    fun refresh() {
        val device = device ?: return
        try {
            load(device)
        } catch (e: MayiException) {
            update { it.copy(syncStatus = describe(e)) }
        }
    }

    /** Reads what the screens list. The vault counts as open once that worked. */
    @Throws(MayiException::class)
    private fun load(device: VaultDevice) {
        val secrets = device.listSecrets()
        val devices = device.devices()
        val machines = device.machines()
        val log = device.auditTail(200u)
        update { it.copy(secrets = secrets, devices = devices, machines = machines, log = log, vault = VaultStatus.Open) }
    }

    /** Creates or replaces a secret. Returns an error message on failure. */
    fun saveSecret(
        name: String, level: UByte, values: Map<String, String>, allow: List<String>, maxGrantSecs: ULong,
        login: Boolean = false, sites: List<String> = emptyList(), tags: List<String> = emptyList(),
    ): String? = attempt { it.putSecret(name, level, values, allow, maxGrantSecs, login, sites, tags) }

    /** Changes a secret's expected commands, websites, grant cap and tags, keeping its values. */
    fun updateRules(
        name: String, allow: List<String>, maxGrantSecs: ULong, sites: List<String>, tags: List<String> = emptyList(),
    ): String? = attempt { it.updateRules(name, allow, maxGrantSecs, sites, tags) }

    /** Drops the note that a secret should be replaced, once the owner checked it needs no replacing. */
    fun dismissRotation(name: String): String? = attempt { it.dismissRotation(name) }

    fun deleteSecret(name: String): String? = attempt { it.removeSecret(name) }

    private fun <T> result(action: (VaultDevice) -> T): Result<T> {
        val device = device ?: return Result.failure(IllegalStateException("The vault is not open."))
        return try {
            val value = action(device)
            refresh()
            Result.success(value)
        } catch (e: MayiException) {
            Result.failure(IllegalStateException(describe(e)))
        }
    }

    /**
     * An invitation for a machine to pair (`mayi pair TOKEN` there), valid for
     * [ttlSecs]. The machine may use only what [acl] allows.
     */
    fun startPairing(ttlSecs: ULong, acl: AclRecord): Result<String> {
        update { it.copy(lastPaired = null) }
        return result { it.startPairing(emptyList(), ttlSecs, acl) }
    }

    /** Changes which secrets a paired machine, or the agents behind it, may use. */
    fun setMachineAcl(id: String, acl: AclRecord): String? = attempt { it.setMachineAcl(id, acl) }

    /** Changes which secrets the agents on a vault device may use. */
    fun setAgentsAcl(deviceId: String, acl: AclRecord): String? = attempt { it.setAgentsAcl(deviceId, acl) }

    /** Who could use a secret with these tags: "Agents on …" and paired machines. */
    fun usableBy(name: String, tags: List<String>): List<String> =
        runCatching { device?.usableBy(name, tags) }.getOrNull() ?: emptyList()

    /** An invitation for a new device to scan or paste, valid for [ttlSecs]. */
    fun startEnrolment(ttlSecs: ULong): Result<String> {
        update { it.copy(lastDeviceAdded = null) }
        return result { it.startEnrolment(emptyList(), ttlSecs) }
    }

    /** A join waiting for the owner to agree to what it will do. */
    private var pendingJoin: VaultJoin? = null

    /**
     * Starts joining another device's vault with its invitation, keeping
     * this phone's secrets: returns what it will do. Blocks.
     */
    fun prepareJoin(token: String): Result<VaultJoin> {
        cancelJoin()
        return result { it.prepareJoin(token.trim()) }.onSuccess { pendingJoin = it }
    }

    /** Does it; returns whether the app must restart. Blocks: may ask for a fingerprint. */
    fun finishJoin(): Result<Boolean> {
        val join = pendingJoin ?: return Result.failure(IllegalStateException("This join has ended; start again."))
        pendingJoin = null
        return result { join.finish() }
    }

    /** Gives up, leaving this phone's vault as it is. */
    fun cancelJoin() {
        pendingJoin?.cancel()
        pendingJoin = null
    }

    fun cancelInvitation() {
        device?.cancelPairing()
    }

    /** Removes a device; returns the secrets it could read, to rotate. */
    fun removeDevice(id: String): Result<List<String>> = result { it.removeDevice(id) }

    /** Creates the offline recovery key, shown once. Blocks: may ask for a fingerprint. */
    fun createRecoveryKey(): Result<String> =
        result { it.createRecoveryKey("Share level 4 secrets with the recovery key") }

    /**
     * Whether the vault is open and holds nothing yet, so joining another one
     * loses nothing. A vault that did not open is not empty: its lists were
     * never read.
     */
    val vaultIsEmpty: Boolean
        get() = state.let { s ->
            s.vault == VaultStatus.Open && s.secrets.isEmpty() && s.machines.none { !it.revoked } &&
                s.devices.none { !it.thisDevice && !it.removed }
        }

    /**
     * Stops accepting requests from a machine. Returns the names of the
     * secrets it was given, which it may still know: to rotate.
     */
    fun revokeMachine(id: String): Result<List<String>> = result { it.revokeMachine(id) }

    /**
     * Adds the device that shows [code], the code a new device shows while it
     * has no vault. It receives the whole vault; a fingerprint is asked for if
     * level 4 keys must be shared. Blocks: call off the main thread. Returns
     * the new device's name.
     */
    fun addDevice(code: String): Result<String> {
        val device = device ?: return Result.failure(IllegalStateException("The vault is not open."))
        return try {
            val name = device.addDeviceByCode(code.trim())
            refresh()
            Result.success(name)
        } catch (e: MayiException) {
            Result.failure(IllegalStateException(describe(e)))
        }
    }

    private fun attempt(action: (VaultDevice) -> Unit): String? {
        val device = device ?: return "The vault is not open."
        return try {
            action(device)
            refresh()
            null
        } catch (e: MayiException) {
            describe(e)
        }
    }

    /** Syncs with the vault's other devices. Blocks; call off the main thread. */
    fun sync() {
        val device = device ?: return
        // Where this phone is now goes out with the sync.
        runCatching { device.republish() }
        val status = try {
            device.syncAll().joinToString("  ·  ") { r -> "${r.device}: ${r.error ?: "up to date"}" }
        } catch (e: MayiException) {
            describe(e)
        }
        update { it.copy(syncStatus = status.ifEmpty { null }) }
        refresh()
    }

    companion object {
        fun describe(e: Throwable): String = when (e) {
            is MayiException.Failed -> e.detail
            else -> e.message ?: e.toString()
        }
    }
}

/**
 * Allowing this request leads to the fingerprint: a level 4 secret is asked
 * about. It is allowed once, then the fingerprint prompt opens; the core
 * grants nothing in it for the session, whatever the answer.
 */
val PromptInfo.needsFingerprint: Boolean
    get() = secrets.any { it.needsApproval && it.level.toInt() == 4 }
