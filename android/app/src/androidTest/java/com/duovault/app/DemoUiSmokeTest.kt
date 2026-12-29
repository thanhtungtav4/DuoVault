package com.duovault.app

import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.Rect
import android.os.Build
import android.util.Log
import android.view.WindowManager
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.core.graphics.Insets
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Rule
import org.junit.Test

/** No user identity, storage, or backend. The demo is reset for each Activity launch. */
class DemoUiSmokeTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun lockSpaceDetailsBackQuotaAndLockAgain() {
        // Cờ phải luôn được đặt; capture chỉ là quan sát, không thay kiểm trên thiết bị thật.
        val windowFlags = compose.activity.window.attributes.flags
        assertNotEquals(0, windowFlags and WindowManager.LayoutParams.FLAG_SECURE)
        text(R.string.lock_heading).assertExists()
        text(R.string.lock_unlock).performClick()
        text(R.string.vault_title).assertExists()
        text(R.string.tab_spaces).performClick()
        text(R.string.space_demo_family).performClick()
        text(R.string.space_detail_title).assertExists()
        val members = compose.activity.resources.getQuantityString(R.plurals.space_detail_members_count, 2, 2)
        compose.onNodeWithText(members).assertExists()
        checkSecureCapture("space-detail")
        text(R.string.common_back).performClick()
        text(R.string.space_demo_family).assertExists()
        text(R.string.tab_settings).performClick()
        text(R.string.settings_plan).performClick()
        text(R.string.quota_title).assertExists()
        checkSecureCapture("quota")
        text(R.string.common_lock).performClick()
        text(R.string.lock_heading).assertExists()

        // Tạo lại Activity giữ két mở; rời màn hình thì khóa.
        text(R.string.lock_unlock).performClick()
        compose.activityRule.scenario.recreate()
        text(R.string.vault_title).assertExists()
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        text(R.string.lock_heading).assertExists()
    }

    @Test
    fun packagedMemberResourcesForEnglishAndVietnamese() {
        assertEquals(listOf("0 members", "1 member", "2 members"), memberLabels("en"))
        assertEquals(listOf("0 thành viên", "1 thành viên", "2 thành viên"), memberLabels("vi"))
    }

    /** Capture refusal is an observation, not proof of OS-wide protection. Never persist pixels. */
    private fun checkSecureCapture(screen: String) {
        val content = compose.runOnIdle {
            assertNotEquals(
                0,
                compose.activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE,
            )
            val view = compose.activity.findViewById<android.view.View>(android.R.id.content)
            check(view.isShown && view.isLaidOut && view.width > 0 && view.height > 0)
            val origin = IntArray(2)
            view.getLocationOnScreen(origin)
            val appContent = Rect(origin[0], origin[1], origin[0] + view.width, origin[1] + view.height)
            val window = compose.activity.window
            val decor = window.decorView
            val insets = checkNotNull(ViewCompat.getRootWindowInsets(decor))
                .getInsets(WindowInsetsCompat.Type.systemBars())
            val windowBounds = if (Build.VERSION.SDK_INT >= 30) {
                compose.activity.windowManager.currentWindowMetrics.bounds
            } else {
                // API 29: decor occupies the window; insets are relative to that root.
                val decorOrigin = IntArray(2)
                decor.getLocationOnScreen(decorOrigin)
                Rect(
                    decorOrigin[0], decorOrigin[1],
                    decorOrigin[0] + decor.width, decorOrigin[1] + decor.height,
                )
            }
            contentOutsideSystemBars(appContent, windowBounds, insets)
        }
        val shot = InstrumentationRegistry.getInstrumentation().uiAutomation.takeScreenshot()
        if (shot == null) {
            Log.i("DuoVaultSecureTest", "$screen: capture unavailable")
            return
        }
        try {
            // Some platform versions return a hardware-backed bitmap.
            val readable = if (shot.config == Bitmap.Config.HARDWARE) {
                checkNotNull(shot.copy(Bitmap.Config.ARGB_8888, false))
            } else {
                shot
            }
            try {
                assertBlackContent(readable, content)
                Log.i("DuoVaultSecureTest", "$screen: app content redacted")
            } finally {
                if (readable !== shot) readable.recycle()
            }
        } finally {
            shot.recycle()
        }
    }

    /** Edge-to-edge content may extend under system-owned pixels on every side. */
    private fun contentOutsideSystemBars(content: Rect, window: Rect, insets: Insets): Rect {
        assertTrue("App and window bounds must be nonempty", !content.isEmpty && !window.isEmpty)
        val nonBarWindow = Rect(
            window.left + insets.left,
            window.top + insets.top,
            window.right - insets.right,
            window.bottom - insets.bottom,
        )
        assertTrue("Window must contain a non-system-bar area", !nonBarWindow.isEmpty)
        val cropped = Rect(content)
        assertTrue("App content must intersect the non-system-bar window", cropped.intersect(nonBarWindow))
        return cropped
    }

    /** Test oracle: inspect the entire app-content rectangle, not unrelated system bars. */
    private fun assertBlackContent(shot: Bitmap, content: Rect) {
        assertTrue(
            "App content must be fully inside the captured display",
            content.width() > 0 && content.height() > 0 &&
                content.left >= 0 && content.top >= 0 &&
                content.right <= shot.width && content.bottom <= shot.height,
        )
        val pixels = IntArray(content.width())
        try {
            for (y in content.top until content.bottom) {
                shot.getPixels(pixels, 0, pixels.size, content.left, y, pixels.size, 1)
                assertTrue("Captured app content must be black", pixels.all { it and 0x00ffffff == 0 })
            }
        } finally {
            pixels.fill(0)
        }
    }

    @Test
    fun redactionOracleRejectsNonBlackContentAndInvalidBounds() {
        val shot = Bitmap.createBitmap(4, 4, Bitmap.Config.ARGB_8888)
        try {
            shot.eraseColor(android.graphics.Color.BLACK)
            val window = Rect(0, 0, 4, 4)
            val bars = Insets.of(1, 1, 1, 1)
            val content = contentOutsideSystemBars(window, window, bars)
            assertEquals(Rect(1, 1, 3, 3), content)
            assertEquals(Rect(2, 1, 3, 2), contentOutsideSystemBars(Rect(2, 0, 4, 2), window, bars))
            assertEquals(window, contentOutsideSystemBars(window, window, Insets.NONE))
            // Non-app pixels on each system-bar edge do not affect the app-content observation.
            for (offset in 0 until 4) {
                shot.setPixel(offset, 0, android.graphics.Color.WHITE)
                shot.setPixel(offset, 3, android.graphics.Color.WHITE)
                shot.setPixel(0, offset, android.graphics.Color.WHITE)
                shot.setPixel(3, offset, android.graphics.Color.WHITE)
            }
            assertBlackContent(shot, content)
            shot.setPixel(2, 2, android.graphics.Color.WHITE)
            assertThrows(AssertionError::class.java) { assertBlackContent(shot, content) }
            assertThrows(AssertionError::class.java) { assertBlackContent(shot, Rect(0, 0, 5, 5)) }
            assertThrows(AssertionError::class.java) { assertBlackContent(shot, Rect(1, 1, 1, 1)) }
            assertThrows(AssertionError::class.java) {
                contentOutsideSystemBars(window, window, Insets.of(2, 2, 2, 2))
            }
            assertThrows(AssertionError::class.java) {
                contentOutsideSystemBars(Rect(0, 0, 4, 1), window, bars)
            }
        } finally {
            shot.recycle()
        }
    }

    private fun memberLabels(language: String): List<String> {
        val target = InstrumentationRegistry.getInstrumentation().targetContext
        val config = Configuration(target.resources.configuration).apply {
            setLocale(Locale.forLanguageTag(language))
        }
        val localized = target.createConfigurationContext(config).resources
        return (0..2).map { count ->
            localized.getQuantityString(R.plurals.space_detail_members_count, count, count)
        }
    }

    private fun text(resId: Int) = compose.onNodeWithText(compose.activity.getString(resId))
}
