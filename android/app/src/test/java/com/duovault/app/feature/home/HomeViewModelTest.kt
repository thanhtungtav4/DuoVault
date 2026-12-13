package com.duovault.app.feature.home

import org.junit.Assert.assertEquals
import org.junit.Test

class HomeViewModelTest {
    @Test
    fun startsLocked() {
        assertEquals(HomeViewModel.State.LOCKED, HomeViewModel().state.value)
    }

    @Test
    fun toggleLockAlternates() {
        val model = HomeViewModel()
        model.toggleLock()
        assertEquals(HomeViewModel.State.UNLOCKED, model.state.value)
        model.toggleLock()
        assertEquals(HomeViewModel.State.LOCKED, model.state.value)
    }
}
