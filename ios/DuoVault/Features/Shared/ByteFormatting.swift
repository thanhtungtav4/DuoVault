import Foundation

/// Định dạng số byte theo locale của app (ngôn ngữ bản địa hóa đang hiển thị,
/// kể cả ngôn ngữ riêng từng app), không theo locale định dạng của máy:
/// vi: 5.368.709.120; en: 5,368,709,120.
enum ByteFormatting {
    private static let bytesPerGiB: Double = 1_073_741_824

    /// Locale khớp với bản địa hóa mà bundle của app đang dùng.
    static var appLocale: Locale {
        guard let localization = Bundle.main.preferredLocalizations.first else {
            return .current
        }
        return Locale(identifier: localization)
    }

    /// "5 GiB (5.368.709.120 byte)" theo chuỗi địa phương hóa quota.bytes.format.
    static func gibibytesWithBytes(_ bytes: Int64, locale: Locale = appLocale) -> String {
        String(
            format: String(localized: "quota.bytes.format"),
            locale: locale,
            gibibytesNumber(bytes, locale: locale),
            grouped(bytes, locale: locale)
        )
    }

    /// "1,25 GiB" theo chuỗi địa phương hóa quota.gib.format.
    static func gibibytes(_ bytes: Int64, locale: Locale = appLocale) -> String {
        String(
            format: String(localized: "quota.gib.format"),
            locale: locale,
            gibibytesNumber(bytes, locale: locale)
        )
    }

    static func gibibytesNumber(_ bytes: Int64, locale: Locale) -> String {
        let formatter = NumberFormatter()
        formatter.locale = locale
        formatter.numberStyle = .decimal
        formatter.minimumFractionDigits = 0
        formatter.maximumFractionDigits = 2
        let value = Double(bytes) / bytesPerGiB
        return formatter.string(from: NSNumber(value: value)) ?? "\(value)"
    }

    static func grouped(_ bytes: Int64, locale: Locale) -> String {
        let formatter = NumberFormatter()
        formatter.locale = locale
        formatter.numberStyle = .decimal
        formatter.maximumFractionDigits = 0
        return formatter.string(from: NSNumber(value: bytes)) ?? "\(bytes)"
    }
}
