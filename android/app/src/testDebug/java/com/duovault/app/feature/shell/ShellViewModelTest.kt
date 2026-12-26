package com.duovault.app.feature.shell

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Kiểm tra từng chuyển trạng thái của ShellViewModel, gồm cả chuyển không hợp lệ (no-op). */
class ShellViewModelTest {
    private fun unlockedModel(): ShellViewModel {
        val model = ShellViewModel()
        model.onActivityResumed()
        model.unlockDemo()
        return model
    }

    @Test
    fun startsLockedOnVaultTab() {
        assertEquals(ShellState.INITIAL, ShellViewModel().state.value)
        assertTrue(ShellViewModel().state.value.isLocked)
    }

    @Test
    fun unlockDemoOpensVaultContent() {
        val model = ShellViewModel()
        model.onActivityResumed()
        model.unlockDemo()
        assertEquals(
            ShellState(
                isLocked = false,
                tab = ShellTab.VAULT,
                detail = ShellDetail.NONE,
                content = ShellContentState.CONTENT,
            ),
            model.state.value,
        )
    }

    @Test
    fun unlockDemoWhileUnlockedIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.unlockDemo()
        assertEquals(ShellTab.SPACES, model.state.value.tab)
        assertFalse(model.state.value.isLocked)
    }

    @Test
    fun lockResetsEverything() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.lock()
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun lockWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.lock()
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun coverDefaultsClosedAndBlocksUnlockWhilePaused() {
        val model = ShellViewModel()
        assertTrue(model.privacyCovered.value)
        model.unlockDemo()
        assertTrue(model.state.value.isLocked)
        model.onActivityResumed()
        assertFalse(model.privacyCovered.value)
        model.unlockDemo()
        assertFalse(model.state.value.isLocked)
        model.onActivityPaused()
        assertTrue(model.privacyCovered.value)
        model.onActivityStopped(isChangingConfigurations = false)
        model.onActivityResumed()
        assertFalse(model.privacyCovered.value)
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun leavingForegroundLocksAndResetsNavigation() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.onActivityStopped(isChangingConfigurations = false)
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun configurationChangeKeepsUnlockedState() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        val before = model.state.value
        model.onActivityStopped(isChangingConfigurations = true)
        assertEquals(before, model.state.value)
    }

    @Test
    fun leavingForegroundWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.onActivityStopped(isChangingConfigurations = false)
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun selectTabSwitchesTabs() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        assertEquals(ShellTab.SPACES, model.state.value.tab)
        model.selectTab(ShellTab.SETTINGS)
        assertEquals(ShellTab.SETTINGS, model.state.value.tab)
        model.selectTab(ShellTab.VAULT)
        assertEquals(ShellTab.VAULT, model.state.value.tab)
    }

    @Test
    fun selectTabClearsDetailAndPlaceholder() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.selectTab(ShellTab.VAULT)
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        model.showErrorDemo()
        model.selectTab(ShellTab.SPACES)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun selectTabWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.selectTab(ShellTab.SETTINGS)
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun openSpaceDetailFromSpacesContent() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        assertEquals(ShellDetail.SPACE, model.state.value.detail)
    }

    @Test
    fun openSpaceDetailFromOtherTabIsNoOp() {
        val model = unlockedModel()
        model.openSpaceDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        model.selectTab(ShellTab.SETTINGS)
        model.openSpaceDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
    }

    @Test
    fun openSpaceDetailFromPlaceholderIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.showEmptyDemo()
        model.openSpaceDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
    }

    @Test
    fun openQuotaFromSettings() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        assertEquals(ShellDetail.QUOTA, model.state.value.detail)
    }

    @Test
    fun openQuotaFromOtherTabIsNoOp() {
        val model = unlockedModel()
        model.openQuota()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        model.selectTab(ShellTab.SPACES)
        model.openQuota()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
    }

    @Test
    fun closeDetailReturnsToTab() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        model.closeDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        assertEquals(ShellTab.SETTINGS, model.state.value.tab)
    }

    @Test
    fun closeDetailWithoutDetailIsNoOp() {
        val model = unlockedModel()
        model.closeDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        assertFalse(model.state.value.isLocked)
    }

    @Test
    fun showEmptyAndErrorDemoOnListTabs() {
        val model = unlockedModel()
        model.showEmptyDemo()
        assertEquals(ShellContentState.EMPTY, model.state.value.content)
        model.showErrorDemo()
        assertEquals(ShellContentState.ERROR, model.state.value.content)
        model.selectTab(ShellTab.SPACES)
        model.showEmptyDemo()
        assertEquals(ShellContentState.EMPTY, model.state.value.content)
        model.showErrorDemo()
        assertEquals(ShellContentState.ERROR, model.state.value.content)
    }

    @Test
    fun showPlaceholderOnSettingsIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SETTINGS)
        model.showEmptyDemo()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
        model.showErrorDemo()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun showPlaceholderInDetailIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.showEmptyDemo()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
        model.showErrorDemo()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun showPlaceholderWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.showEmptyDemo()
        assertEquals(ShellState.INITIAL, model.state.value)
        model.showErrorDemo()
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun restoreDemoContentExitsEmptyAndError() {
        val model = unlockedModel()
        model.showEmptyDemo()
        model.restoreDemoContent()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
        model.showErrorDemo()
        model.restoreDemoContent()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun restoreDemoContentInContentIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.restoreDemoContent()
        assertEquals(ShellTab.SPACES, model.state.value.tab)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun fullJourneyLockUnlockDetailQuotaRelock() {
        val model = ShellViewModel()
        model.onActivityResumed()
        model.unlockDemo()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.closeDetail()
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        model.lock()
        assertEquals(ShellState.INITIAL, model.state.value)
        model.unlockDemo()
        assertEquals(ShellTab.VAULT, model.state.value.tab)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun openSpaceDetailFromErrorIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.showErrorDemo()
        model.openSpaceDetail()
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        assertEquals(ShellContentState.ERROR, model.state.value.content)
    }

    @Test
    fun reopeningDetailWhileInDetailIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.openSpaceDetail()
        assertEquals(ShellDetail.SPACE, model.state.value.detail)
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        model.openQuota()
        assertEquals(ShellDetail.QUOTA, model.state.value.detail)
    }

    @Test
    fun openOtherDetailWhileInDetailIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.openQuota()
        assertEquals(ShellDetail.SPACE, model.state.value.detail)
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        model.openSpaceDetail()
        assertEquals(ShellDetail.QUOTA, model.state.value.detail)
    }

    @Test
    fun closeDetailWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.closeDetail()
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun restoreDemoContentWhileLockedIsNoOp() {
        val model = ShellViewModel()
        model.restoreDemoContent()
        assertEquals(ShellState.INITIAL, model.state.value)
    }

    @Test
    fun restoreDemoContentInDetailKeepsDetail() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.restoreDemoContent()
        assertEquals(ShellDetail.SPACE, model.state.value.detail)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun reselectingSameTabClearsDetailAndPlaceholder() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SPACES)
        model.openSpaceDetail()
        model.selectTab(ShellTab.SPACES)
        assertEquals(ShellTab.SPACES, model.state.value.tab)
        assertEquals(ShellDetail.NONE, model.state.value.detail)
        model.showEmptyDemo()
        model.selectTab(ShellTab.SPACES)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun lockFromPlaceholderResetsEverything() {
        val model = unlockedModel()
        model.showErrorDemo()
        model.lock()
        assertEquals(ShellState.INITIAL, model.state.value)
        model.unlockDemo()
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }

    @Test
    fun showPlaceholderInQuotaDetailIsNoOp() {
        val model = unlockedModel()
        model.selectTab(ShellTab.SETTINGS)
        model.openQuota()
        model.showEmptyDemo()
        model.showErrorDemo()
        assertEquals(ShellDetail.QUOTA, model.state.value.detail)
        assertEquals(ShellContentState.CONTENT, model.state.value.content)
    }
}
