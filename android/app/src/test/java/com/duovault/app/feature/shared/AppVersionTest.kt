package com.duovault.app.feature.shared

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/** Version hiển thị lấy từ package; thiếu/rỗng thì chưa rõ, không bịa số. */
class AppVersionTest {
    @Test
    fun resolveKeepsPackageVersionName() {
        assertEquals("0.1.0", AppVersion.resolve("0.1.0"))
        assertEquals("0.1.0", AppVersion.resolve("  0.1.0  "))
    }

    @Test
    fun resolveTreatsMissingVersionAsUnknown() {
        assertNull(AppVersion.resolve(null))
        assertNull(AppVersion.resolve(""))
        assertNull(AppVersion.resolve("   "))
    }
}
