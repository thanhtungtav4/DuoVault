#if DEBUG && targetEnvironment(simulator)
import Foundation
import Security

/// Keychain và chỗ trống cho két thử. Khóa chỉ ở máy này, chỉ đọc được khi máy mở khóa.
final class DevVaultPlatform: Platform {
    private let service: String
    private let folder: URL

    init(service: String = "com.duovault.dev-vault", folder: URL) {
        self.service = service
        self.folder = folder
    }

    func load(item: SecretItem) throws -> Data? {
        var query = query(for: item)
        query[kSecReturnData] = true
        var found: CFTypeRef?
        switch SecItemCopyMatching(query as CFDictionary, &found) {
        case errSecSuccess:
            guard let data = found as? Data else { throw PlatformError.Unavailable }
            return data
        case errSecItemNotFound:
            return nil
        default:
            throw PlatformError.Unavailable
        }
    }

    func save(item: SecretItem, value: Data) throws {
        let query = query(for: item)
        // Ghi lại cả mức truy cập, để mục cũ có mức yếu hơn không giữ nguyên mức đó.
        let content: [CFString: Any] = [
            kSecValueData: value,
            kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        ]
        var status = SecItemUpdate(query as CFDictionary, content as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd(query.merging(content) { _, new in new } as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw PlatformError.Unavailable }
    }

    func freeBytes() -> UInt64? {
        let values = try? folder.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey])
        // Simulator có thể trả 0 khi không biết; để lõi tự gặp lỗi đĩa đầy thật.
        guard let free = values?.volumeAvailableCapacityForImportantUsage, free > 0 else { return nil }
        return UInt64(free)
    }

    private func query(for item: SecretItem) -> [CFString: Any] {
        let account = switch item {
        case .deviceKey: "device-key"
        case .identity: "identity"
        case .anchor: "anchor"
        }
        return [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecAttrSynchronizable: false,
        ]
    }
}

extension DevVault {
    /// Thư mục riêng, không vào bản sao lưu iCloud, khóa cùng máy.
    static func onThisDevice() throws -> DevVault {
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        // Keep the XCTest fixture on real storage and Keychain across relaunches,
        // isolated from the simulator's interactive dev vault and other test runs.
        let fixture = ProcessInfo.processInfo.environment["DUETVAULT_UI_VAULT_FIXTURE"]
            .flatMap(UUID.init(uuidString:))?.uuidString
        let folderName = fixture.map { "dev-vault-ui-\($0)" } ?? "dev-vault"
        let service = fixture.map { "com.duovault.dev-vault.ui.\($0)" } ?? "com.duovault.dev-vault"
        var folder = support.appendingPathComponent(folderName, isDirectory: true)
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true,
            attributes: [.protectionKey: FileProtectionType.complete]
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try folder.setResourceValues(values)
        return DevVault(root: folder.path, platform: DevVaultPlatform(service: service, folder: folder))
    }
}
#endif
