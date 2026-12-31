package com.duovault.app

import com.duovault.app.feature.journey.Journey
import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class JourneyTest {
    private val source = File("../../design/demo/Journey.tsv").readText()

    @Test
    fun expiryAndRevocationInvalidateOldChoices() {
        var state = Journey(source)
        fun walk(sequence: String) {
            sequence.split(" ").forEach { target ->
                state = state.select(state.choices.first { it.target == target })
            }
        }
        walk("unlock vault spaces cloud mode policy review room invite link receive compare approve confirm member")
        val viewer = state.choices.first { it.target == "memberView" }
        walk("timedOut")
        assertEquals("timedOut", state.select(viewer).back().route)
        walk("renew member memberView revoked room")
        assertFalse("joined" in state.flags)
        assertFalse(state.choices.any { it.target == "member" })
        assertTrue(state.choices.any { it.target == "invite" })
    }

    @Test
    fun scenarios() {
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
                assertTrue(state.choices.isNotEmpty())
                assertTrue(state.paragraphs.isNotEmpty())
                assertFalse(state.paragraphs.any { it.startsWith("?") })
                if (action.changes.isNotEmpty()) assertFalse(state.canReturn)
            }
        }
    }
}
