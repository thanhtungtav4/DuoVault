package com.duovault.app
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import uniffi.duovault_core.CoreException
import uniffi.duovault_core.CoreSession
import uniffi.duovault_core.VaultLockState
import uniffi.duovault_core.coreVersion
import uniffi.duovault_core.ensureFormatVersionSupported
import uniffi.duovault_core.formatVersion
import uniffi.duovault_core.validateInputLen

class NativeCorePackageTest {
    @Test fun nativeVersionAndLock() {
        assertEquals("@EXPECTED@", coreVersion())
        assertEquals(0.toUShort(), formatVersion())
        CoreSession().use { session ->
            assertEquals(VaultLockState.LOCKED, session.lockState())
            session.lock()
            session.lock()
            assertEquals(VaultLockState.LOCKED, session.lockState())
            assertThrows(CoreException.VaultLocked::class.java) { session.requireUnlocked() }
        }
    }

    @Test fun nativeInvalidInput() {
        validateInputLen(1_048_576UL)
        assertThrows(CoreException.InputTooLarge::class.java) { validateInputLen(1_048_577UL) }
        assertThrows(CoreException.UnsupportedFormatVersion::class.java) { ensureFormatVersionSupported(0U.toUShort()) }
    }
}
