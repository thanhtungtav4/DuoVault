package com.duovault.app.feature.devvault

import android.content.Context
import android.view.WindowManager
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.ComposeTimeoutException
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.isEnabled
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.lifecycle.Lifecycle
import androidx.test.core.app.ActivityScenario
import androidx.test.platform.app.InstrumentationRegistry
import com.duovault.app.MainActivity
import com.duovault.app.R
import java.io.File
import java.security.KeyStore
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/** App thật, lõi Rust thật, Keystore thật; mật khẩu và ảnh giả. */
@OptIn(ExperimentalTestApi::class)
class DevVaultUiSmokeTest {
    @get:Rule val compose = createEmptyComposeRule()
    private val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    private val password = "mat khau gia"

    @Before @After fun clean() {
        for (name in listOf("dev-vault", "dev-vault-keys")) File(context.noBackupFilesDir, name).deleteRecursively()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("com.duovault.dev-vault")
    }

    @Test fun createAddLockAndReadBackInANewActivity() {
        ActivityScenario.launch(MainActivity::class.java).use { scenario ->
            scenario.onActivity {
                assertNotEquals(0, it.window.attributes.flags and WindowManager.LayoutParams.FLAG_SECURE)
            }
            tap(R.string.dev_vault_open)
            waitFor("devvault.confirm")
            compose.onNodeWithTag("devvault.password").performTextInput(password)
            compose.onNodeWithTag("devvault.confirm").performTextInput(password)
            assertNotEquals(password, fieldText("devvault.password"))
            compose.onNodeWithTag("devvault.password.toggle").performClick()
            assertEquals(password, fieldText("devvault.password"))
            assertNotEquals(password, fieldText("devvault.confirm"))
            compose.onNodeWithTag("devvault.password.toggle").performClick()
            assertNotEquals(password, fieldText("devvault.password"))
            tap(R.string.devvault_create_action)
            waitFor("devvault.recovery.key")
            val recovery = compose.onNodeWithTag("devvault.recovery.key").fetchSemanticsNode()
                .config.getOrNull(SemanticsProperties.Text)!!.single().text
            assertTrue(recovery.isNotBlank())
            // Xoay máy dựng lại Activity: khóa chỉ hiện một lần nên không được mất.
            scenario.recreate()
            waitFor("devvault.recovery.key")
            tap(R.string.devvault_recovery_done)
            waitForText(R.string.devvault_empty_title)
            tap(R.string.devvault_sample)
            waitFor("devvault.photo")
            view()

            // Mất tiêu điểm là khóa, chưa cần khuất hẳn, và không còn gì của két trên màn hình.
            scenario.moveToState(Lifecycle.State.STARTED)
            scenario.moveToState(Lifecycle.State.RESUMED)
            waitForText(R.string.lock_heading)
            compose.onNodeWithTag("devvault.viewer.image").assertDoesNotExist()
            compose.onNodeWithTag("devvault.photo").assertDoesNotExist()
        }
        // Activity và ViewModel mới, nên khóa phải đọc lại từ Keystore.
        ActivityScenario.launch(MainActivity::class.java).use {
            tap(R.string.dev_vault_open)
            waitForText(R.string.devvault_unlock_title)
            compose.onNodeWithTag("devvault.password").performTextInput("sai mat khau")
            tap(R.string.devvault_unlock_action)
            waitForText(R.string.devvault_error_wrong_password)
            compose.onNodeWithTag("devvault.photo").assertDoesNotExist()
            tap(R.string.devvault_unlock_recovery)
            tap(R.string.devvault_unlock_password)
            compose.onNodeWithTag("devvault.password").performTextInput(password)
            tap(R.string.devvault_unlock_action)
            waitFor("devvault.photo")
            assertEquals(1, compose.onAllNodesWithTag("devvault.photo").fetchSemanticsNodes().size)
            view()
            compose.onNodeWithText(context.getString(R.string.common_back)).performClick()
            compose.onNodeWithTag("devvault.lock").performClick()
            waitForText(R.string.lock_heading)
        }
    }

    private fun view() {
        compose.waitUntil(TIMEOUT) { compose.onAllNodesWithTag("devvault.photo").fetchSemanticsNodes().isNotEmpty() }
        // Lần chạm lúc két còn bận bị bỏ qua có chủ đích, nên đợi nút thêm ảnh sáng lại.
        compose.waitUntilExactlyOneExists(hasText(context.getString(R.string.devvault_sample)) and isEnabled(), TIMEOUT)
        compose.onNodeWithTag("devvault.photo").performClick()
        waitFor("devvault.viewer.image")
    }

    private fun fieldText(tag: String) = compose.onNodeWithTag(tag).fetchSemanticsNode()
        .config.getOrNull(SemanticsProperties.EditableText)?.text

    private fun tap(id: Int) {
        val label = hasText(context.getString(id)) and hasClickAction() and isEnabled()
        compose.waitUntilExactlyOneExists(label, TIMEOUT)
        val node = compose.onNode(label)
        // Bàn phím có thể che nút trong màn nhập; màn không cuộn thì bấm thẳng.
        runCatching { node.performScrollTo() }
        node.performClick()
    }

    private fun waitFor(tag: String) = waitFor(hasTestTag(tag))
    private fun waitForText(id: Int) = waitFor(hasText(context.getString(id)))

    /** Hết giờ thì nói két đang báo gì: thông báo là chữ cố định, không chứa bí mật. */
    private fun waitFor(matcher: SemanticsMatcher) = try {
        compose.waitUntilExactlyOneExists(matcher, TIMEOUT)
    } catch (error: ComposeTimeoutException) {
        val notice = compose.onAllNodesWithTag("devvault.notice").fetchSemanticsNodes()
            .flatMap { it.config.getOrNull(SemanticsProperties.Text).orEmpty() }.joinToString { it.text }
        throw AssertionError("${matcher.description}; notice: $notice", error)
    }

    private companion object {
        /** Argon2 trên emulator dùng chung CPU chậm hơn máy thật nhiều. */
        const val TIMEOUT = 60_000L
    }
}
