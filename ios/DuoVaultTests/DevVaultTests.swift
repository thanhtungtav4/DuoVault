#if DEBUG && targetEnvironment(simulator)
import UIKit
import XCTest
@testable import DuoVault

/// Keychain giả trong bộ nhớ: bản kiểm thử không ký nên không dùng được Keychain thật.
private final class MemoryPlatform: Platform, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [SecretItem: Data] = [:]
    private var refused: SecretItem?

    func load(item: SecretItem) throws -> Data? { lock.withLock { items[item] } }
    func save(item: SecretItem, value: Data) throws {
        try lock.withLock {
            if refused == item { throw PlatformError.Unavailable }
            items[item] = value
        }
    }
    func freeBytes() -> UInt64? { nil }
    func refuse(_ item: SecretItem?) { lock.withLock { refused = item } }
}

/// Giữ một lần mở két lại giữa chừng để đóng app đúng lúc đó.
private final class SlowVault: DevVaultProtocol, @unchecked Sendable {
    let started = DispatchSemaphore(value: 0)
    let mayFinish = DispatchSemaphore(value: 0)

    func exists() throws -> Bool { true }
    func unlock(password: String) throws -> OpenedVault {
        started.signal()
        mayFinish.wait()
        return OpenedVault(readOnly: false, unreadableFiles: 0)
    }
    func photos() throws -> [Photo] { [Photo(id: "a", name: "a", addedAt: 0, byteCount: 1)] }
    func addPhoto(photo: NewPhoto) throws -> AddedPhoto { throw VaultError.Locked }
    func create(password: String) throws -> String { throw VaultError.Locked }
    func isUnlocked() -> Bool { false }
    func lock() {}
    func photo(id: String) throws -> Data { throw VaultError.Locked }
    func remove(id: String) throws {}
    func thumbnail(id: String) throws -> Data { throw VaultError.Locked }
    func unlockWithRecovery(recoveryKey: String) throws -> OpenedVault { throw VaultError.Locked }
}

/// Chạy lõi Rust thật trên hệ tệp của simulator.
@MainActor
final class DevVaultTests: XCTestCase {
    private let password = "mật khẩu giả"
    private let platform = MemoryPlatform()
    private var folder = URL(fileURLWithPath: "/")

    override func setUp() async throws {
        folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    }

    override func tearDown() async throws {
        try? FileManager.default.removeItem(at: folder)
    }

    private func newModel() -> DevVaultModel {
        DevVaultModel { [folder, platform] in DevVault(root: folder.path, platform: platform) }
    }

    private func modelWithVault() async throws -> (DevVaultModel, recovery: String) {
        let model = newModel()
        await model.open()
        XCTAssertEqual(model.screen, .create)
        await model.create(password: password, confirmation: password)
        guard case .recoveryKey(let recovery) = model.screen else {
            throw VaultError.NoVault
        }
        await model.recoveryKeySaved()
        XCTAssertEqual(model.screen, .photos)
        return (model, recovery)
    }

    func testPhotoSurvivesLockingAndANewAppLaunch() async throws {
        let (first, _) = try await modelWithVault()
        await first.addSample()
        XCTAssertNil(first.notice)
        XCTAssertEqual(first.photos.count, 1)
        first.close()

        let model = newModel()
        await model.open()
        XCTAssertEqual(model.screen, .unlock)
        await model.unlock(secret: "sai", isRecoveryKey: false)
        XCTAssertEqual(model.screen, .unlock)
        XCTAssertEqual(model.notice, "devvault.error.WrongPassword")
        await model.unlock(secret: password, isRecoveryKey: false)
        let photo = try XCTUnwrap(model.photos.first)
        XCTAssertNotNil(model.thumbnails[photo.id])
        await model.view(photo)
        let image = try XCTUnwrap(model.viewed?.image)
        XCTAssertEqual(image.size, CGSize(width: 1_200, height: 1_600))
    }

    func testDecryptedBytesAreExactlyTheOriginal() async throws {
        let vault = DevVault(root: folder.path, platform: platform)
        _ = try vault.create(password: password)
        let original = DevVaultPhoto.sample(number: 3)
        let added = try vault.addPhoto(photo: XCTUnwrap(DevVaultPhoto.prepare(original, name: "Ảnh")))
        XCTAssertTrue(added.settled)
        XCTAssertEqual(try vault.photo(id: added.id), original)
        let files = try XCTUnwrap(FileManager.default.enumerator(at: folder, includingPropertiesForKeys: nil))
        let jpegStart = original.prefix(16)
        let written = files.allObjects.compactMap { $0 as? URL }.filter { !$0.hasDirectoryPath }
        XCTAssertGreaterThanOrEqual(written.count, 6)
        for file in written {
            XCTAssertNil(try Data(contentsOf: file).range(of: jpegStart), "Bản rõ trên đĩa")
        }
    }

    func testClosingForgetsEverythingOnScreen() async throws {
        let (model, _) = try await modelWithVault()
        await model.addSample()
        await model.view(try XCTUnwrap(model.photos.first))
        model.close()
        XCTAssertFalse(model.isVisible)
        XCTAssertTrue(model.photos.isEmpty)
        XCTAssertTrue(model.thumbnails.isEmpty)
        XCTAssertNil(model.viewed)
        await model.open()
        XCTAssertEqual(model.screen, .unlock)
    }

    func testRecoveryKeyOpensTheVault() async throws {
        let (model, recovery) = try await modelWithVault()
        model.close()
        await model.open()
        await model.unlock(secret: recovery.lowercased(), isRecoveryKey: true)
        XCTAssertEqual(model.screen, .photos)
    }

    func testShortOrMismatchedPasswordCreatesNothing() async {
        let model = newModel()
        await model.open()
        await model.create(password: "1234567", confirmation: "1234567")
        XCTAssertEqual(model.notice, "devvault.error.short")
        await model.create(password: password, confirmation: password + "x")
        XCTAssertEqual(model.notice, "devvault.error.mismatch")
        model.close()
        await model.open()
        XCTAssertEqual(model.screen, .create)
    }

    func testRemovingAndUnreadablePhotos() async throws {
        let (model, _) = try await modelWithVault()
        await model.add(count: 1) { _ in Data("không phải ảnh".utf8) }
        XCTAssertEqual(model.notice, "devvault.error.unreadable")
        XCTAssertTrue(model.photos.isEmpty)
        await model.addSample()
        await model.addSample()
        XCTAssertEqual(model.photos.count, 2)
        let gone = try XCTUnwrap(model.photos.first)
        await model.view(gone)
        await model.remove(gone)
        XCTAssertNil(model.viewed)
        XCTAssertEqual(model.photos.count, 1)
        XCTAssertFalse(model.photos.contains(gone))
    }

    func testUnsavedAnchorWarnsAgainstDeletingTheOriginal() async throws {
        let (model, _) = try await modelWithVault()
        platform.refuse(.anchor)
        await model.addSample()
        XCTAssertEqual(model.photos.count, 1)
        XCTAssertEqual(model.notice, "devvault.error.unsettled")
    }

    func testClosingWhileUnlockingStaysClosed() async {
        let vault = SlowVault()
        let model = DevVaultModel { vault }
        await model.open()
        let password = password
        let unlocking = Task { await model.unlock(secret: password, isRecoveryKey: false) }
        await Task.detached { vault.waitUntilStarted() }.value
        model.close()
        vault.mayFinish.signal()
        await unlocking.value
        XCTAssertEqual(model.screen, .closed)
        XCTAssertTrue(model.photos.isEmpty)
    }
}

private extension SlowVault {
    func waitUntilStarted() { started.wait() }
}
#endif
