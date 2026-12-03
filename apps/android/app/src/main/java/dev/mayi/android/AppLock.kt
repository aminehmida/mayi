package dev.mayi.android

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import java.util.concurrent.CopyOnWriteArrayList

/**
 * Whether the owner has confirmed with a fingerprint since Mayi last locked:
 * when the screen went off, or after five minutes in the background. While
 * unlocked, showing values, pairing and the like ask nothing more; level 4
 * secrets still ask on every use.
 *
 * Screens read [unlocked] as Compose state, and hear [lock] as it happens, so
 * the values they show are hidden before Mayi is drawn again.
 */
class AppLock(private val authenticate: (String) -> Boolean) {
    var unlocked by mutableStateOf(false)
        private set

    /** Counts locks, so that a fingerprint given as Mayi locks does not unlock it. */
    private var locks = 0
    private val guard = Any()
    private val listeners = CopyOnWriteArrayList<() -> Unit>()

    /** Asks for a fingerprint once, then stays unlocked until [lock]. Blocks. */
    @Synchronized
    fun unlock(reason: String): Boolean {
        if (!unlocked) {
            val before = synchronized(guard) { locks }
            val confirmed = authenticate(reason)
            // Locked while the prompt was up (the screen went off): it stays locked.
            synchronized(guard) { if (locks == before) unlocked = confirmed }
        }
        return unlocked
    }

    /** Locks, and tells the screens at once. On the main thread. */
    fun lock() {
        synchronized(guard) {
            locks++
            unlocked = false
        }
        listeners.forEach { it() }
    }

    /** Calls [listener] each time Mayi locks, on the main thread. */
    fun observe(listener: () -> Unit) = listeners.add(listener)

    fun unobserve(listener: () -> Unit) = listeners.remove(listener)
}
