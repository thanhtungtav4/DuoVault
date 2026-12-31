package com.duovault.app

import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.isDisplayed
import androidx.compose.ui.unit.Density
import com.duovault.app.feature.journey.JourneyScreen
import com.duovault.app.ui.theme.DuoVaultTheme
import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.WindowManager
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onFirst
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test

class JourneySmokeTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun previewStatesAndBackgroundLock() {
        compose.onNodeWithText("Dữ liệu mẫu · Bắt đầu").performScrollTo().performClick()
        listOf("Chưa có nội dung", "Đang tải…", "Không thể tải dữ liệu").forEach {
            compose.onNodeWithText("Dữ liệu mẫu").performClick()
            compose.onNodeWithText(it).assertExists()
            compose.onNodeWithTag("go.email").assertDoesNotExist()
        }
        compose.onNodeWithText("Thử lại").performClick()
        compose.onNodeWithTag("go.email").assertExists()
        compose.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(androidx.lifecycle.Lifecycle.State.RESUMED)
        compose.onNodeWithText("Dữ liệu mẫu · Bắt đầu").assertExists()
        compose.onNodeWithTag("demo.start").assertDoesNotExist()
    }

    @Test
    fun maximumFontScaleKeepsActionsReachable() {
        compose.runOnUiThread {
            compose.activity.setContent {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    DuoVaultTheme { JourneyScreen {} }
                }
            }
        }
        for (route in listOf("email", "otp", "password", "key", "bio", "backup", "vault",
            "settings", "close", "closing", "settings", "spaces", "vault")) {
            compose.onNodeWithContentDescription("Khóa").assertIsDisplayed()
            compose.onAllNodesWithTag("go.$route").onFirst().performScrollTo().assertIsDisplayed().performClick()
            compose.onNodeWithTag("demo.$route").assertExists()
        }
    }

    @Test
    fun nativeScenarios() {
        val test = InstrumentationRegistry.getInstrumentation()
        val paths = test.context.assets.open("JourneySmoke.txt").bufferedReader().use { it.readLines() }
        val captured = mutableSetOf<String>()
        val readOnly = setOf("guestPhoto", "guestVideo", "auxPhoto", "auxVideo")
        val owner = setOf("photo", "video", "playing", "spacePhoto", "spaceVideo")
        val viewersChecked = mutableSetOf<String>()
        paths.forEach { path ->
            compose.onNodeWithText("Dữ liệu mẫu · Bắt đầu").performScrollTo().performClick()
            (listOf("start") + path.split(" ")).forEachIndexed { index, route ->
                if (index > 0) {
                    val button = compose.onAllNodesWithTag("go.$route").onFirst()
                    if (!button.isDisplayed()) button.performScrollTo()
                    button.performClick()
                    if (compose.onAllNodesWithTag("mode.continue").fetchSemanticsNodes().isNotEmpty() &&
                        route in setOf("policy", "onlinePolicy", "free")) {
                        compose.onNodeWithTag("mode.continue").performScrollTo().performClick()
                    }
                }
                compose.onNodeWithTag("demo.$route").assertExists()
                compose.onNodeWithText("Dữ liệu mẫu").assertExists()
                if ((route in readOnly || route in owner) && viewersChecked.add(route)) {
                    for (label in listOf("Vào Space", "Xuất", "Xóa")) {
                        val tool = compose.onNodeWithText(label)
                        if (route in readOnly) tool.assertDoesNotExist() else tool.assertExists()
                    }
                    compose.onNodeWithText("Thông tin").assertExists()
                    if (route in readOnly) compose.onNodeWithText("Đóng").assertExists()
                }
                if (InstrumentationRegistry.getArguments().getString("demoShots") == "yes" && captured.add(route)) {
                    // Render only the synthetic preview hierarchy, never change secure window flags.
                    val activity = compose.activity
                    val image = compose.runOnIdle {
                        assertNotEquals(0, activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
                        val view = activity.window.decorView
                        Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).also { view.draw(Canvas(it)) }
                    }
                    File(activity.cacheDir, "android-$route.png").outputStream().use {
                        image.compress(Bitmap.CompressFormat.PNG, 100, it)
                    }
                    image.recycle()
                }
            }
            compose.onNodeWithContentDescription("Khóa").performClick()
        }
        assertEquals(readOnly + owner, viewersChecked)
    }
}
