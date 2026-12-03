package dev.mayi.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppLockTest {
    private val asked = mutableListOf<String>()
    private var fingerprint = true

    private val lock = AppLock { reason ->
        asked.add(reason)
        fingerprint
    }

    @Test
    fun asksOnceThenStaysUnlocked() {
        assertFalse(lock.unlocked)
        assertTrue(lock.unlock("Unlock Mayi"))
        assertTrue(lock.unlock("Show GITHUB_TOKEN"))
        assertTrue(lock.unlocked)
        assertEquals(listOf("Unlock Mayi"), asked)
    }

    @Test
    fun aRefusedFingerprintLeavesItLocked() {
        fingerprint = false
        assertFalse(lock.unlock("Unlock Mayi"))
        assertFalse(lock.unlocked)
        // Asked again next time, not refused for good.
        fingerprint = true
        assertTrue(lock.unlock("Unlock Mayi"))
        assertEquals(2, asked.size)
    }

    @Test
    fun lockingTellsTheScreensAtOnceAndAsksAgain() {
        lock.unlock("Unlock Mayi")
        var unlockedWhenTold: Boolean? = null
        val screen = { unlockedWhenTold = lock.unlocked }
        lock.observe(screen)
        lock.lock()
        // Heard as it happens, already locked: the screen hides values before Mayi is drawn again.
        assertEquals(false, unlockedWhenTold)
        assertFalse(lock.unlocked)
        assertTrue(lock.unlock("Unlock Mayi"))
        assertEquals(2, asked.size)

        lock.unobserve(screen)
        unlockedWhenTold = null
        lock.lock()
        assertNull(unlockedWhenTold)
    }

    @Test
    fun aFingerprintGivenAsItLocksDoesNotUnlockIt() {
        // The screen goes off while the prompt is up, and the prompt still reports success.
        var screenGoesOff = true
        lateinit var racing: AppLock
        racing = AppLock { _ ->
            if (screenGoesOff) {
                screenGoesOff = false
                racing.lock()
            }
            true
        }
        assertFalse(racing.unlock("Unlock Mayi"))
        assertFalse(racing.unlocked)
        // Asked again with no lock in between, it unlocks.
        assertTrue(racing.unlock("Unlock Mayi"))
    }
}
