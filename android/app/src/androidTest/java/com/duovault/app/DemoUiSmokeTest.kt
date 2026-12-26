package com.duovault.app

import android.content.res.Configuration
import android.graphics.Bitmap
import android.view.WindowManager
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.Lifecycle
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.Locale
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test

/** No user identity, storage, or backend. The demo is reset for each Activity launch. */
class DemoUiSmokeTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun lockSpaceDetailsBackQuotaAndLockAgain() {
        // Chỉ kiểm cờ đã đặt; việc hệ thống chặn thật phải kiểm tay trên thiết bị.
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
        captureScreen("duetvault-android-space-detail")
        text(R.string.common_back).performClick()
        text(R.string.space_demo_family).assertExists()
        text(R.string.tab_settings).performClick()
        text(R.string.settings_plan).performClick()
        text(R.string.quota_title).assertExists()
        captureScreen("duetvault-android-quota")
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

    /** FLAG_SECURE: ảnh nhận được dự kiến bị hệ thống che đen, không dùng để duyệt giao diện. */
    private fun captureScreen(name: String) {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val shot = checkNotNull(instrumentation.uiAutomation.takeScreenshot())
        try {
            File(compose.activity.cacheDir, "$name.png").outputStream().use { output ->
                check(shot.compress(Bitmap.CompressFormat.PNG, 100, output))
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
