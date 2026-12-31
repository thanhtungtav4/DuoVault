package com.duovault.app.feature.journey

/** Shared demo script. A mutation invalidates all earlier confirmations and viewers. */
internal class Journey private constructor(
    val pages: Map<String, Page>,
    val route: String = "start",
    val flags: Set<String> = emptySet(),
    private val history: List<String> = emptyList(),
) {
    data class Choice(val label: String, val target: String, val requires: List<String>, val changes: List<String>)
    data class Page(val title: String, val detail: String, val choices: List<Choice>)

    constructor(source: String) : this(
        source.lineSequence().filterNot { it.startsWith("#") }.map { it.split('\t') }
            .filter { it.size >= 4 }.associate { row ->
                row[0] to Page(row[1], row[2], row.drop(3).map { field ->
                    val parts = field.split(':') + listOf("", "", "")
                    Choice(parts[0], parts[1], parts[2].split(',').filter(String::isNotEmpty),
                        parts[3].split(',').filter(String::isNotEmpty))
                })
            },
    )

    val page get() = pages[route]
    private fun matches(conditions: List<String>) = conditions.all {
        if (it.startsWith("!")) it.drop(1) !in flags else it in flags
    }

    val choices get() = page?.choices.orEmpty().filter { matches(it.requires) }
    val paragraphs get() = page?.detail.orEmpty().split('|').mapNotNull { part ->
        if (!part.startsWith('?')) return@mapNotNull part
        val fields = part.drop(1).split('=', limit = 2)
        fields.getOrNull(1)?.takeIf { matches(fields[0].split(',')) }
    }

    val canReturn get() = history.isNotEmpty()

    fun back() = if (canReturn) Journey(pages, history.last(), flags, history.dropLast(1)) else this

    fun select(choice: Choice): Journey {
        if (choice !in choices || choice.target !in pages) return this
        val updated = flags.toMutableSet()
        choice.changes.forEach {
            when {
                it == "reset" -> updated.clear()
                it.startsWith("!") -> updated.remove(it.drop(1))
                else -> updated.add(it)
            }
        }
        val stack = when {
            choice.changes.isNotEmpty() -> emptyList()
            choice.target in history -> history.takeWhile { it != choice.target }
            choice.target == route -> history
            else -> history + route
        }
        return Journey(pages, choice.target, updated, stack)
    }
}
