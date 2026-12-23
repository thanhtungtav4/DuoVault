import Foundation

/// Uses the app's compiled String Catalog (English plural rules, unchanged Vietnamese).
enum SpaceMemberLabel {
    static func text(for count: Int, bundle: Bundle = .main) -> String {
        let format = bundle.localizedString(forKey: "space.detail.members.format", value: nil, table: nil)
        return String.localizedStringWithFormat(format, Int64(count))
    }
}
