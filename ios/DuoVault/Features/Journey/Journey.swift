#if DEBUG
import Foundation

/// The same finite scenarios drive both native previews. Only visible choices can fire.
struct Journey {
    struct Choice: Equatable {
        let label: String
        let target: String
        let requires: [String]
        let changes: [String]

        init(_ source: String) {
            let parts = source.components(separatedBy: ":") + ["", "", ""]
            label = parts[0]
            target = parts[1]
            requires = parts[2].split(separator: ",").map(String.init)
            changes = parts[3].split(separator: ",").map(String.init)
        }
    }

    struct Page {
        let title: String
        let detail: String
        let choices: [Choice]
    }

    static let source = Bundle.main.url(forResource: "Journey", withExtension: "tsv")
        .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
    private(set) var pages: [String: Page] = [:]
    private(set) var route = "start"
    private(set) var flags: Set<String> = []
    private var history: [String] = []

    init(source: String = Journey.source) {
        for line in source.split(whereSeparator: \.isNewline) where !line.hasPrefix("#") {
            let row = line.components(separatedBy: "\t")
            guard row.count >= 4 else { continue }
            pages[row[0]] = Page(title: row[1], detail: row[2], choices: row.dropFirst(3).map(Choice.init))
        }
    }

    var page: Page? { pages[route] }
    var choices: [Choice] {
        page?.choices.filter { choice in
            choice.requires.allSatisfy { flag in
                flag.first == "!" ? !flags.contains(String(flag.dropFirst())) : flags.contains(flag)
            }
        } ?? []
    }

    var canReturn: Bool { !history.isEmpty }

    mutating func back() {
        if let last = history.popLast() { route = last }
    }

    mutating func select(_ choice: Choice) {
        guard choices.contains(choice), pages[choice.target] != nil else { return }
        if choice.changes.isEmpty {
            if let index = history.firstIndex(of: choice.target) {
                history.removeSubrange(index...)
            } else if route != choice.target {
                history.append(route)
            }
        } else {
            // Never back into an obsolete approval, viewer or destructive confirmation.
            history.removeAll()
            for flag in choice.changes {
                if flag == "reset" { flags.removeAll() }
                else if flag.first == "!" { flags.remove(String(flag.dropFirst())) }
                else { flags.insert(flag) }
            }
        }
        route = choice.target
    }
}
#endif
