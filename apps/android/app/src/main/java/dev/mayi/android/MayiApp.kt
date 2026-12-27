package dev.mayi.android

import android.app.AlarmManager
import android.app.Application
import android.app.KeyguardManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.graphics.drawable.Icon
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.Handler
import android.os.Looper
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import android.os.Process
import android.os.SystemClock
import android.provider.Settings
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.mayi.ffi.JoinInvitation
import dev.mayi.ffi.joinVault
import java.io.File
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

private const val CHANNEL_SERVICE = "service"
private const val CHANNEL_REQUESTS = "requests"
private const val CHANNEL_NOTICES = "notices"
private const val NOTE_SERVICE = 1
private const val NOTE_ATTENTION = 2
/** A level 2 notice's notification: this id, tagged with its run. */
private const val NOTE_NOTICE = 3
private const val ACTION_STOP = "dev.mayi.android.STOP"
private const val ACTION_NOTICE_CLEARED = "dev.mayi.android.NOTICE_CLEARED"
private const val EXTRA_RUN = "run"
private const val EXTRA_NOTICE_TITLE = "notice.title"
private const val EXTRA_NOTICE_COMMAND = "notice.command"
private const val EXTRA_NOTICE_FROM = "notice.from"
/** The logo's blue, for the notification icon where Android shows it in colour. */
private const val LOGO_BLUE = 0xFF1F4FD8.toInt()
/** An intent extra: open on the Requests tab. */
const val EXTRA_OPEN_REQUESTS = "dev.mayi.android.OPEN_REQUESTS"

/** Port paired machines and other devices connect to. */
private const val PORT: UShort = 7462u

/** How often the restart check runs. */
private const val RESTART_CHECK_MS = 15 * 60 * 1000L

/** Makers whose battery savers are known to stop apps that Android itself keeps. */
private val strictMakers = setOf("samsung", "xiaomi", "oneplus", "huawei", "honor", "oppo", "vivo", "realme", "meizu", "asus", "sony")

class MayiApp : Application() {
    val controller = MayiController(userActive = { userActive() }, onIncoming = { stayAwakeBriefly() })

    /** The activity on screen, if any: where a fingerprint prompt can be shown. */
    @Volatile
    var foreground: MainActivity? = null

    /** Emulators have no secure hardware; a debug build may still be tried on one. */
    private val onEmulator: Boolean
        get() = Build.HARDWARE == "ranchu" || Build.HARDWARE == "goldfish" || Build.FINGERPRINT.contains("generic")

    private val keys: KeystoreKeys by lazy {
        KeystoreKeys(
            allowSoftwareKeys = BuildConfig.DEBUG && onEmulator, authenticate = ::authenticate,
            cancelAuthentication = ::cancelAuthentication,
        )
    }
    private val vaultFile: File get() = File(filesDir, "vault.db")

    val hasVault: Boolean get() = vaultFile.exists()

    val defaultDeviceName: String
        get() = Settings.Global.getString(contentResolver, Settings.Global.DEVICE_NAME) ?: Build.MODEL

    /** Whether the owner confirmed since Mayi last locked; screens observe it. */
    val appLock = AppLock { authenticate(it) }

    /**
     * The owner confirmed with a fingerprint since the screen last locked, so
     * showing values, pairing and the like ask nothing more. Level 4 secrets
     * still ask on every use. Compose state, so screens follow it.
     */
    val unlocked: Boolean get() = appLock.unlocked

    /** When the app last went to the background, or 0 while it is on screen. */
    @Volatile
    var backgroundSince = 0L

    /** Asks for a fingerprint once, then stays unlocked until [lock]. Blocks. */
    fun unlock(reason: String = "Unlock Mayi"): Boolean = appLock.unlock(reason)

    /** Locks, and has the screens hide the values they show. On the main thread. */
    fun lock() = appLock.lock()

    /**
     * A recovery key just made, until the owner says it is saved. It is not
     * stored and cannot be shown again, so it is kept here, in memory only,
     * rather than by the screen that shows it, which Android may recreate.
     */
    val newRecoveryKey = androidx.compose.runtime.mutableStateOf<String?>(null)

    /** Whether this phone can hold a vault at all: it needs a strong biometric. */
    val biometricsReady: Boolean
        get() = BiometricManager.from(this).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS

    /**
     * Whether Android leaves Mayi running while the phone sleeps (battery use
     * "Unrestricted"). Without it, requests may not reach the phone, and the
     * restart check cannot bring the service back.
     */
    val backgroundAllowed: Boolean
        get() = getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(packageName)

    /** Shows Android's dialog that lets Mayi run in the background. */
    fun askToRunInBackground(context: Context) {
        context.startActivity(
            Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
    }

    /** For phones whose maker stops apps anyway: the page that says what else to turn off. */
    val makerHelpPage: String?
        get() = Build.MANUFACTURER.lowercase().takeIf { it in strictMakers }?.let { "https://dontkillmyapp.com/$it" }

    /** The phone is unlocked and its screen on: its owner is using it. */
    private fun userActive(): Boolean =
        getSystemService(PowerManager::class.java).isInteractive &&
            !getSystemService(KeyguardManager::class.java).isKeyguardLocked

    private val wakeLock by lazy {
        getSystemService(PowerManager::class.java)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "mayi:incoming")
            .apply { setReferenceCounted(false) }
    }

    /** A machine connected: stay awake long enough for its request to arrive and be shown. */
    private fun stayAwakeBriefly() = wakeLock.acquire(30_000)

    /**
     * Every 15 minutes, starts the service again if Android stopped it.
     * Android allows that while Mayi may run in the background. Rescheduling
     * replaces the earlier alarm.
     */
    fun scheduleRestartCheck() {
        getSystemService(AlarmManager::class.java).setInexactRepeating(
            AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + RESTART_CHECK_MS, RESTART_CHECK_MS, restartCheck())
    }

    private fun restartCheck(): PendingIntent = PendingIntent.getBroadcast(
        this, 0, Intent(this, RestartCheck::class.java), PendingIntent.FLAG_IMMUTABLE)

    private val prefs by lazy { getSharedPreferences("mayi", MODE_PRIVATE) }

    /** The owner chose Exit: Mayi stays off, restarts of the phone included, until it is opened again. */
    private var exited: Boolean
        get() = prefs.getBoolean("exited", false)
        set(value) {
            prefs.edit().putBoolean("exited", value).commit()
        }

    /**
     * Stops serving until the app is opened again: no restart check, no
     * service, and no process, since the listener and sync live in it.
     */
    fun exit() {
        exited = true
        getSystemService(AlarmManager::class.java).cancel(restartCheck())
        stopService(Intent(this, VaultService::class.java))
        getSystemService(NotificationManager::class.java).cancelAll()
        Handler(Looper.getMainLooper()).postDelayed({ Process.killProcess(Process.myPid()) }, 300)
    }

    /** The app was opened: serve again, even after Exit. */
    fun opened() {
        exited = false
        ensureServing()
    }

    /** The app's version, as the release names it. */
    val version: String by lazy { packageManager.getPackageInfo(packageName, 0).versionName ?: "" }

    override fun onCreate() {
        super.onCreate()
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_SERVICE, "Vault availability", NotificationManager.IMPORTANCE_MIN))
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_REQUESTS, "Requests needing you", NotificationManager.IMPORTANCE_HIGH))
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL_NOTICES, "Secrets used without asking", NotificationManager.IMPORTANCE_DEFAULT))
        controller.observe { state ->
            if (state.pending.isNotEmpty() && foreground == null) {
                alert("An agent is waiting for your approval")
            } else if (state.signIns.isNotEmpty() && foreground == null) {
                alert("Sign in to ${state.signIns.first().name} again: a command is waiting")
            } else if (state.pending.isEmpty() && state.signIns.isEmpty() && !waitingForScreen) {
                manager.cancel(NOTE_ATTENTION)
            }
            showNotices(state.notices)
        }
        // The service is not started here: the process may be starting in the
        // background, where Android refuses a foreground service. It is started
        // by the screen, the boot receiver and the restart check instead.
        if (hasVault && !exited) scheduleRestartCheck()
        // Locks when the screen goes off.
        ContextCompat.registerReceiver(
            this,
            object : BroadcastReceiver() {
                override fun onReceive(context: Context, intent: Intent) = lock()
            },
            IntentFilter(Intent.ACTION_SCREEN_OFF),
            ContextCompat.RECEIVER_NOT_EXPORTED,
        )
    }

    /**
     * Keeps the vault serving, if there is one. Only allowed while the app is
     * on screen, just after boot, or while Mayi may run in the background;
     * elsewhere it does nothing.
     */
    fun ensureServing() {
        if (!hasVault || exited) return
        try {
            startService()
        } catch (e: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException: not allowed from here.
        }
    }

    private fun startService() {
        ContextCompat.startForegroundService(this, Intent(this, VaultService::class.java))
    }

    /**
     * Opens the vault and starts serving. Safe to call more than once: it
     * tries again what failed. How it went is in the controller's state, for
     * the screens and the notification. Returns an error message if the
     * vault did not open, else null, even if other devices cannot reach it
     * ([MayiController.State.unreachable]).
     */
    @Synchronized
    fun open(): String? = try {
        // The keys are made inside, so a Keystore failure counts as the vault failing to open.
        controller.open(vaultFile.path, defaultDeviceName, { keys }, PORT)
        publish()
        scheduleRestartCheck()
        null
    } catch (e: Exception) {
        MayiController.describe(e)
    }

    private fun publish() {
        Thread { controller.sync() }.start()
        watchNetwork()
    }

    private val settle = Handler(Looper.getMainLooper())
    private var watchingNetwork = false

    /**
     * Tells the other devices where this phone is after a network change (a
     * new Wi-Fi, mobile data, a VPN such as Tailscale coming up), once the
     * burst of changes has settled.
     */
    @Synchronized
    private fun watchNetwork() {
        if (watchingNetwork) return
        watchingNetwork = true
        val changed = Runnable { Thread { if (controller.republish()) controller.sync() }.start() }
        val callback = object : ConnectivityManager.NetworkCallback() {
            private fun soon() {
                settle.removeCallbacks(changed)
                settle.postDelayed(changed, 2_000)
            }
            override fun onAvailable(network: Network) = soon()
            override fun onLost(network: Network) = soon()
            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = soon()
        }
        // VPNs included: a plain request leaves them out.
        val everything = NetworkRequest.Builder().removeCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build()
        getSystemService(ConnectivityManager::class.java).registerNetworkCallback(everything, callback)
    }

    /** Creates a new vault on this phone. Returns an error message on failure. */
    fun createVault(): String? = open().also { if (it == null) startService() }

    /** Joins the vault of another device with its enrolment token. Blocks. */
    fun join(token: String): String? = try {
        joinVault(vaultFile.path, defaultDeviceName, keys, token.trim())
        open().also { if (it == null) startService() }
    } catch (e: Exception) {
        MayiController.describe(e)
    }

    /** A code for a device that holds the vault to scan or paste, valid ten minutes. */
    fun openJoinCode(): JoinInvitation = JoinInvitation.open(emptyList(), 600u)

    /**
     * Waits until a device with the vault adds this phone through [code],
     * then opens the vault. Blocks. Returns an error message, or null.
     */
    fun joinByCode(code: JoinInvitation): String? = try {
        code.wait(vaultFile.path, defaultDeviceName, keys)
        open().also { if (it == null) startService() }
    } catch (e: Exception) {
        MayiController.describe(e)
    }

    /** Whether requests that arrive in the background can reach the user. */
    val notificationsBlocked: Boolean
        get() {
            val manager = NotificationManagerCompat.from(this)
            val channel = manager.getNotificationChannel(CHANNEL_REQUESTS)
            return !manager.areNotificationsEnabled() || channel?.importance == NotificationManager.IMPORTANCE_NONE
        }

    /**
     * Moves this phone's empty vault aside and restarts the app into setup,
     * to join another vault. The file is kept, renamed. Returns an error
     * message if the vault is not open, or not empty.
     */
    fun setAsideEmptyVault(activity: android.app.Activity): String? {
        if (controller.state.vault != MayiController.VaultStatus.Open) {
            return "Your vault is not open, so Mayi cannot tell whether it is empty, and will not set it aside."
        }
        if (!controller.vaultIsEmpty) return "This vault holds secrets or other devices, so Mayi will not replace it."
        return moveVaultAside(activity)
    }

    /**
     * Moves this phone's vault aside whatever it holds, once the owner
     * confirms, to join another vault without its secrets. Blocks.
     */
    fun setAsideVault(activity: android.app.Activity): String? {
        if (controller.state.vault != MayiController.VaultStatus.Open) return "Your vault is not open."
        if (!authenticate("Set this phone’s vault aside")) return "Joining another vault needs your fingerprint."
        return moveVaultAside(activity)
    }

    private fun moveVaultAside(activity: android.app.Activity): String? {
        val stamp = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.ROOT).format(java.util.Date())
        filesDir.listFiles { f -> f.name == "vault.db" || f.name.startsWith("vault.db-") }?.forEach {
            it.renameTo(File(filesDir, "set-aside-$stamp-${it.name}"))
        }
        if (vaultFile.exists()) return "The vault file could not be set aside."
        restart(activity)
        return null
    }

    /** Starts the app afresh, into the vault it finds or setup. */
    fun restart(activity: android.app.Activity) {
        stopService(Intent(this, VaultService::class.java))
        // The core keeps its port open until the process ends, so start afresh.
        activity.startActivity(
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        Runtime.getRuntime().exit(0)
    }

    /**
     * Shows the fingerprint prompt and waits for the result. Called on the
     * core's threads and by [appLock], never on the main thread. One prompt
     * at a time: a check waits for the one showing to end, so that two never
     * show at once (two level 4 requests allowed in quick succession, say).
     */
    fun authenticate(reason: String): Boolean = synchronized(oneCheckAtATime) { askForFingerprint(reason) }

    private val oneCheckAtATime = Any()

    /**
     * A level 4 request's check comes once its card was answered, on screen.
     * Other checks can come while the app is not on screen (a device joining
     * with this phone's invitation): those ask for attention with a
     * notification and wait a minute for the user to open the app.
     */
    private fun askForFingerprint(reason: String): Boolean {
        cancelRequested = false
        if (foreground == null) {
            waitingForScreen = true
            alert(reason)
        }
        val deadline = System.currentTimeMillis() + 60_000
        while (foreground == null && !cancelRequested && System.currentTimeMillis() < deadline) Thread.sleep(200)
        waitingForScreen = false
        if (cancelRequested) return false
        val activity = foreground ?: run {
            // Nobody came: the notification goes too, unless a request still waits.
            val state = controller.state
            if (state.pending.isEmpty() && state.signIns.isEmpty()) {
                getSystemService(NotificationManager::class.java).cancel(NOTE_ATTENTION)
            }
            return false
        }
        val result = CompletableFuture<Boolean>()
        activity.runOnUiThread {
            val callback = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    result.complete(true)
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    result.complete(false)
                }
            }
            val info = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Mayi")
                .setSubtitle(reason)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build()
            BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback).also {
                prompt = it
                it.authenticate(info)
            }
        }
        getSystemService(NotificationManager::class.java).cancel(NOTE_ATTENTION)
        return try {
            result.get(120, TimeUnit.SECONDS)
        } catch (e: Exception) {
            false
        }
    }

    /** The fingerprint prompt showing now, if any. */
    @Volatile
    private var prompt: BiometricPrompt? = null

    /** Set when the check was called off before its prompt could show. */
    @Volatile
    private var cancelRequested = false

    /** A check waits for the app to come to the screen: its notification stays up. */
    @Volatile
    private var waitingForScreen = false

    /** Takes down the fingerprint prompt: another device answered, or the requester gave up. */
    private fun cancelAuthentication() {
        cancelRequested = true
        getSystemService(NotificationManager::class.java).cancel(NOTE_ATTENTION)
        val showing = prompt ?: return
        prompt = null
        foreground?.runOnUiThread { showing.cancelAuthentication() }
        getSystemService(NotificationManager::class.java).cancel(NOTE_ATTENTION)
    }

    private fun openAppIntent(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    /** Opens the app on its Requests tab, where the waiting request is. */
    private fun openRequestsIntent(): PendingIntent = PendingIntent.getActivity(
        this, 1, Intent(this, MainActivity::class.java).putExtra(EXTRA_OPEN_REQUESTS, true),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)

    private fun alert(text: String) {
        val notification = Notification.Builder(this, CHANNEL_REQUESTS)
            .setSmallIcon(R.drawable.ic_stat_mayi)
            .setColor(LOGO_BLUE)
            .setContentTitle("Mayi")
            .setContentText(text)
            .setContentIntent(openRequestsIntent())
            .setAutoCancel(true)
            .build()
        getSystemService(NotificationManager::class.java).notify(NOTE_ATTENTION, notification)
    }

    /** What each notice's notification shows, by run: null while it runs. Only [showNotices] uses it. */
    private val noticesShown = HashMap<ULong, String?>()

    /** Notices swiped away while their command ran: not shown again when it ends. */
    private val noticesCleared: MutableSet<ULong> = java.util.concurrent.ConcurrentHashMap.newKeySet()

    /**
     * One notification per level 2 notice, so a secret used while the phone
     * is in a pocket is heard of and can be stopped from there. It follows
     * the notice, and goes when the notice is dismissed in the app. It sounds
     * once, on arrival, and only if the app is not on screen. Called by the
     * controller's observer, one call at a time.
     */
    private fun showNotices(notices: List<MayiController.ActiveNotice>) {
        if (notices.isEmpty() && noticesShown.isEmpty()) return
        val manager = getSystemService(NotificationManager::class.java)
        for (active in notices) {
            val runId = active.notice.runId
            val status = noticeStatus(active)
            val arrived = runId !in noticesShown
            if (!arrived && noticesShown[runId] == status) continue
            noticesShown[runId] = status
            if (runId in noticesCleared) continue
            val quiet = arrived && foreground != null
            manager.notify(noticeTag(runId), NOTE_NOTICE, noticeNotification(runId, NoticeText(active.notice), status, quiet))
        }
        val listed = notices.mapTo(HashSet()) { it.notice.runId }
        for (runId in noticesShown.keys.filter { it !in listed }) {
            manager.cancel(noticeTag(runId), NOTE_NOTICE)
            noticesShown.remove(runId)
            noticesCleared.remove(runId)
        }
    }

    /** How a notice ended, as its card says it; null while the command runs. */
    private fun noticeStatus(active: MayiController.ActiveNotice): String? = when {
        active.stopped -> "Stopped, and its session revoked"
        !active.ended -> null
        active.notice.request.site != null ->
            if (active.exitCode == null || active.exitCode == 0) "Sign-in done" else "Sign-in not completed"
        else -> "Command finished" + (active.exitCode?.let { ", exit $it" } ?: "")
    }

    private fun noticeTag(runId: ULong) = "run $runId"

    /**
     * A notice as a notification: what was used, the command in full, and
     * which machine asked. While the command runs it offers Stop; then it
     * says how it ended, and swiping it away dismisses it in the app too.
     * An update never sounds; [quiet] silences the first post as well.
     */
    private fun noticeNotification(runId: ULong, text: NoticeText, status: String?, quiet: Boolean = false): Notification {
        val builder = Notification.Builder(this, CHANNEL_NOTICES)
            .setSmallIcon(R.drawable.ic_stat_mayi)
            .setColor(LOGO_BLUE)
            .setContentTitle(text.title)
            .setSubText(text.from)
            .setContentText(status ?: text.command)
            .setStyle(Notification.BigTextStyle().bigText(if (status == null) text.command else "${text.command}\n$status"))
            .setContentIntent(openRequestsIntent())
            .setDeleteIntent(noticeIntent(ACTION_NOTICE_CLEARED, runId))
            .setOnlyAlertOnce(true)
        if (quiet) {
            // How NotificationCompat's setSilent does it: a child of a group
            // whose summary alone may sound, and that has no summary.
            builder.setGroup("silent").setGroupAlertBehavior(Notification.GROUP_ALERT_SUMMARY)
        }
        if (status == null) {
            builder.addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, R.drawable.ic_stat_mayi), "Stop", noticeIntent(ACTION_STOP, runId, text),
                )
                    // Stopping is the safe direction, so it works from the lock
                    // screen too, wherever the owner's settings show the notification.
                    .setAuthenticationRequired(false)
                    .build(),
            )
        } else {
            builder.setAutoCancel(true)
        }
        return builder.build()
    }

    /** One per run and action; Stop carries the notice's words, in case Mayi restarted since. */
    private fun noticeIntent(action: String, runId: ULong, text: NoticeText? = null): PendingIntent {
        val intent = Intent(this, NoticeReceiver::class.java).setAction(action).setIdentifier("$action $runId")
            .putExtra(EXTRA_RUN, runId.toLong())
        if (text != null) {
            intent.putExtra(EXTRA_NOTICE_TITLE, text.title).putExtra(EXTRA_NOTICE_COMMAND, text.command)
                .putExtra(EXTRA_NOTICE_FROM, text.from)
        }
        return PendingIntent.getBroadcast(this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    /** Stop, on a notice's notification: the same as Stop on its card. Blocks. */
    internal fun stopFromNotification(runId: ULong, text: NoticeText) {
        // Stopped: the observer shows it. Not stopped but still listed: the
        // command just ended, and the observer shows that instead.
        if (controller.stop(runId) || controller.state.notices.any { it.notice.runId == runId }) return
        // Mayi no longer knows the run, usually because it restarted since.
        getSystemService(NotificationManager::class.java).notify(
            noticeTag(runId), NOTE_NOTICE,
            noticeNotification(runId, text, "Not stopped: it may have ended already, or Mayi restarted since"),
        )
    }

    /** The owner swiped a notice's notification away: once it ended, that dismisses it. */
    internal fun noticeCleared(runId: ULong) {
        val active = controller.state.notices.find { it.notice.runId == runId } ?: return
        if (active.done) controller.dismiss(runId) else noticesCleared.add(runId)
    }

    fun serviceNotification(): Notification = Notification.Builder(this, CHANNEL_SERVICE)
        .setSmallIcon(R.drawable.ic_stat_mayi)
        .setColor(LOGO_BLUE)
        .setContentTitle(
            controller.state.let { state ->
                when {
                    state.vault is MayiController.VaultStatus.Failed -> "Mayi could not open your vault"
                    state.vault != MayiController.VaultStatus.Open -> "Mayi is starting"
                    state.unreachable != null -> "Your agents cannot reach this phone"
                    else -> "Mayi is ready to answer requests"
                }
            },
        )
        .setContentIntent(openAppIntent())
        .addAction(
            Notification.Action.Builder(
                Icon.createWithResource(this, R.drawable.ic_stat_mayi), "Exit",
                PendingIntent.getBroadcast(this, 2, Intent(this, ExitReceiver::class.java), PendingIntent.FLAG_IMMUTABLE),
            ).build(),
        )
        .setOngoing(true)
        .build()
}

/** Keeps the process alive and the vault reachable while the phone is awake. */
class VaultService : Service() {
    private val app get() = application as MayiApp

    /** What the notification last said: whether the vault opened, and whether it can be reached. */
    @Volatile
    private var shown: Pair<MayiController.VaultStatus, String?>? = null

    /** Says in the notification when the vault opens, fails to, or cannot be reached. */
    private val tell = { state: MayiController.State ->
        val now = state.vault to state.unreachable
        if (now != shown) {
            shown = now
            getSystemService(NotificationManager::class.java).notify(NOTE_SERVICE, app.serviceNotification())
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        app.controller.observe(tell)
    }

    override fun onDestroy() {
        app.controller.unobserve(tell)
        super.onDestroy()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        shown = app.controller.state.let { it.vault to it.unreachable }
        startForeground(NOTE_SERVICE, app.serviceNotification())
        // Its error message is not needed here: the outcome is in the
        // controller's state, which the screens and [tell] show.
        Thread { app.open() }.start()
        return START_STICKY
    }
}

/** After a restart, serves again without waiting for the app to be opened. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        (context.applicationContext as MayiApp).ensureServing()
    }
}

/** Exit, from the service notification: see [MayiApp.exit]. */
class ExitReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        (context.applicationContext as MayiApp).exit()
    }
}

/** What a notice's notification says, in the words of its card on the Requests tab. */
internal class NoticeText(val title: String, val command: String, val from: String) {
    constructor(notice: dev.mayi.ffi.NoticeInfo) : this(
        title = notice.request.site?.let { "${notice.secrets.joinToString()} was typed into ${host(it)}" }
            ?: (notice.secrets.joinToString() + if (notice.secrets.size == 1) " was used" else " were used"),
        command = notice.request.site ?: notice.request.command,
        from = "From " + if (notice.request.remote) requesterParts(notice.request.requester).first else "this phone",
    )
}

/** Stop, and swiping away, on a level 2 notice's notification. */
class NoticeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val app = context.applicationContext as MayiApp
        val runId = intent.getLongExtra(EXTRA_RUN, 0).toULong()
        val pending = goAsync()
        // Stopping writes to the vault and tells the requester: off the main thread.
        Thread {
            try {
                when (intent.action) {
                    ACTION_STOP -> app.stopFromNotification(
                        runId,
                        NoticeText(
                            intent.getStringExtra(EXTRA_NOTICE_TITLE) ?: "Mayi",
                            intent.getStringExtra(EXTRA_NOTICE_COMMAND) ?: "",
                            intent.getStringExtra(EXTRA_NOTICE_FROM) ?: "",
                        ),
                    )
                    ACTION_NOTICE_CLEARED -> app.noticeCleared(runId)
                }
            } finally {
                pending.finish()
            }
        }.start()
    }
}

/** Brings the service back if Android stopped it; see [MayiApp.scheduleRestartCheck]. */
class RestartCheck : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        (context.applicationContext as MayiApp).ensureServing()
    }
}
