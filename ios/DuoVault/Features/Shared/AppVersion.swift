import Foundation

/// Phiên bản ứng dụng đọc từ bundle đã cài (CFBundleShortVersionString,
/// sinh từ MARKETING_VERSION trong project.yml), không hardcode trong dữ
/// liệu mẫu và không thêm thư viện. Trả nil khi bundle không khai báo để
/// UI hiện "chưa rõ" thay vì bịa một số phiên bản.
enum AppVersion {
    static var bundleVersion: String? {
        resolve(
            Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        )
    }

    /// Chuẩn hóa chuỗi phiên bản thô của bundle: rỗng/toàn khoảng trắng coi như chưa rõ.
    static func resolve(_ rawVersion: String?) -> String? {
        guard let trimmed = rawVersion?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty
        else {
            return nil
        }
        return trimmed
    }
}
