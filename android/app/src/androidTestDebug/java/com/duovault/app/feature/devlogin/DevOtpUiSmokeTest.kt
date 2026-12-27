package com.duovault.app.feature.devlogin

import android.os.Build
import android.view.WindowManager
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.lifecycle.Lifecycle
import com.duovault.app.MainActivity
import com.duovault.app.R
import org.junit.Assert.assertNotEquals
import org.junit.Rule
import org.junit.Test

/** UI navigation only: no backend, fake or real credentials. */
class DevOtpUiSmokeTest {
    @get:Rule val compose = createAndroidComposeRule<MainActivity>()

    @Test fun devOtpScreenKeepsVaultLockedAndDisappearsOnPause() {
        assertNotEquals(0, compose.activity.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
        text(R.string.lock_heading).assertExists()
        if (Build.HARDWARE !in setOf("ranchu", "goldfish")) {
            text(R.string.dev_otp_open).assertDoesNotExist()
            return
        }
        text(R.string.dev_otp_open).performClick()
        text(R.string.dev_otp_title).assertExists()
        text(R.string.lock_unlock).assertDoesNotExist()
        text(R.string.tab_spaces).assertDoesNotExist()
        compose.activityRule.scenario.moveToState(Lifecycle.State.CREATED)
        compose.activityRule.scenario.moveToState(Lifecycle.State.RESUMED)
        text(R.string.lock_heading).assertExists()
        text(R.string.dev_otp_title).assertDoesNotExist()
        text(R.string.dev_otp_open).performClick()
        text(R.string.dev_otp_close).performClick()
        text(R.string.lock_heading).assertExists()
        text(R.string.dev_otp_title).assertDoesNotExist()
    }

    private fun text(id: Int) = compose.onNodeWithText(compose.activity.getString(id))
}
