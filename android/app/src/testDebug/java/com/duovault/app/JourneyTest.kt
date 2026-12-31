package com.duovault.app

import com.duovault.app.feature.journey.Journey
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Test

class JourneyTest {
    @Test
    fun scenarios() {
        val source = File("../../design/demo/Journey.tsv").readText()
        val initial = Journey(source)
        assertNotNull(initial.page)
        initial.pages.values.flatMap { it.choices }.forEach { assertNotNull(it.label, initial.pages[it.target]) }
        source.lineSequence().filter { it.startsWith("# ") }.forEach { line ->
            var state = initial
            line.split(" ").drop(2).forEach { target ->
                val action = checkNotNull(state.choices.firstOrNull { it.target == target }) {
                    "${state.route} → $target"
                }
                state = state.select(action)
                assertEquals(target, state.route)
                if (action.changes.isNotEmpty()) assertFalse(state.canReturn)
            }
        }
    }
}
