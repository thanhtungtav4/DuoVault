package com.duovault.app

import android.graphics.Bitmap
import android.graphics.Canvas
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertHasClickAction
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import com.duovault.app.feature.shell.LockGateScreen
import com.duovault.app.ui.theme.DuoVaultTheme
import java.io.File
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class LockGateSmokeTest {
    @get:Rule
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun referenceLockGate() {
        val activity = compose.activity
        compose.onNodeWithText(activity.getString(R.string.lock_heading)).assertIsDisplayed()
        val primary = compose.onNodeWithText(activity.getString(R.string.lock_unlock))
            .assertIsDisplayed().assertHasClickAction().fetchSemanticsNode().boundsInRoot
        for (label in listOf("Dữ liệu mẫu · Bắt đầu", activity.getString(R.string.dev_vault_open),
            activity.getString(R.string.dev_otp_open))) {
            val row = compose.onNodeWithText(label).assertIsDisplayed().assertHasClickAction().fetchSemanticsNode().boundsInRoot
            assertTrue(label, row.bottom <= primary.top)
        }
        assertTrue(primary.bottom > activity.window.decorView.height * 0.85f)
        // Render only the synthetic lock hierarchy, like JourneySmokeTest.
        // The system window remains secure; never capture imported media or credentials.
        val image = compose.runOnIdle {
            assertNotEquals(0, activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
            val view = activity.window.decorView
            Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888).also { view.draw(Canvas(it)) }
        }
        File(activity.cacheDir, "android-lock-gate.png").outputStream().use {
            image.compress(Bitmap.CompressFormat.PNG, 100, it)
        }
        image.recycle()
    }

    @Test
    fun allActionsReachableAtTwoHundredPercentText() {
        compose.runOnUiThread {
            compose.activity.setContent {
                CompositionLocalProvider(LocalDensity provides Density(LocalDensity.current.density, 2f)) {
                    DuoVaultTheme { LockGateScreen(onUnlock = {}, onTour = {}, onDevLogin = {}, onDevVault = {}) }
                }
            }
        }
        val activity = compose.activity
        for (label in listOf("Dữ liệu mẫu · Bắt đầu", activity.getString(R.string.dev_vault_open),
            activity.getString(R.string.dev_otp_open), activity.getString(R.string.lock_unlock))) {
            compose.onNodeWithText(label).performScrollTo().assertIsDisplayed().assertHasClickAction()
                .assert(SemanticsMatcher.expectValue(SemanticsProperties.Role, Role.Button))
        }
        compose.runOnIdle {
            assertNotEquals(0, activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
