#if DEBUG && targetEnvironment(simulator)
import UIKit
import XCTest
@testable import DuoVault

/// Keychain giả trong bộ nhớ: bản kiểm thử không ký nên không dùng được Keychain thật.
private final class MemoryPlatform: Platform, @unchecked Sendable {
    private let lock = NSLock()
    private var items: [SecretItem: Data] = [:]
    private var refused: SecretItem?
    private var allowedSaves = 0

    func load(item: SecretItem) throws -> Data? { lock.withLock { items[item] } }
    func save(item: SecretItem, value: Data) throws {
        try lock.withLock {
            if refused == item {
                guard allowedSaves > 0 else { throw PlatformError.Unavailable }
                allowedSaves -= 1
            }
            items[item] = value
        }
    }
    func freeBytes() -> UInt64? { nil }
    /// Lõi ghi mốc hai lần: chuẩn bị, rồi chốt. `allowing: 1` chỉ chặn lần chốt.
    func refuse(_ item: SecretItem?, allowing saves: Int = 0) {
        lock.withLock { refused = item; allowedSaves = saves }
    }
}

/// Két thật, nhưng giữ một lần mở lại trước hoặc sau khi vào lõi để đóng app đúng lúc đó.
private final class SlowVault: DevVaultProtocol, @unchecked Sendable {
    enum Pause { case beforeCore, afterCore, afterScan }

    let started = DispatchSemaphore(value: 0)
    let mayFinish = DispatchSemaphore(value: 0)
    private let vault: DevVault
    private let pause: Pause
    private let once = NSLock()
    private var pausedScan = false

    init(_ vault: DevVault, pause: Pause) {
        self.vault = vault
        self.pause = pause
    }

    private func wait() {
        started.signal()
        mayFinish.wait()
    }

    /// Semaphore không được chờ trực tiếp trong ngữ cảnh async.
    func waitUntilPaused() -> Bool { started.wait(timeout: .now() + 5) == .success }

    func unlock(session: UInt64, password: String) throws -> OpenedVault {
        if pause == .beforeCore { wait() }
        let opened = try vault.unlock(session: session, password: password)
        if pause == .afterCore { wait() }
        return opened
    }
    func session() -> UInt64 { vault.session() }
    func exists() throws -> Bool { try vault.exists() }
    func isUnlocked() -> Bool { vault.isUnlocked() }
    func lock() { vault.lock() }
    func photos(session: UInt64) throws -> [Photo] { try vault.photos(session: session) }
    func scanStep(session: UInt64) throws -> ScanProgress {
        guard !Thread.isMainThread else { throw VaultError.Unavailable }
        var result = try vault.scanStep(session: session)
        let hold = once.withLock {
            guard pause == .afterScan, !pausedScan else { return false }
            pausedScan = true
            return true
        }
        if hold {
            started.signal()
            guard mayFinish.wait(timeout: .now() + 20) == .success else { throw VaultError.Unavailable }
            result.damaged = 1
        }
        return result
    }
    func addPhoto(session: UInt64, photo: NewPhoto) throws -> AddedPhoto { try vault.addPhoto(session: session, photo: photo) }
    func create(session: UInt64, password: String) throws -> String { throw VaultError.Locked }
    func photo(session: UInt64, id: String) throws -> Data { try vault.photo(session: session, id: id) }
    func remove(session: UInt64, id: String) throws -> RemovedPhoto { try vault.remove(session: session, id: id) }
    func thumbnail(session: UInt64, id: String) throws -> Data { try vault.thumbnail(session: session, id: id) }
    func unlockWithRecovery(session: UInt64, recoveryKey: String) throws -> OpenedVault { throw VaultError.Locked }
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

    func testScanCountsInBothBundledLanguages() throws {
        func labels(_ language: String) throws -> [String] {
            let url = try XCTUnwrap(Bundle.main.url(forResource: language, withExtension: "lproj"))
            let bundle = try XCTUnwrap(Bundle(url: url))
            func format(_ key: String) -> String { bundle.localizedString(forKey: "devvault.scan." + key, value: nil, table: nil) }
            return [
                String.localizedStringWithFormat(format("checking %lld %lld"), Int64(1), Int64(3)),
                String.localizedStringWithFormat(format("damaged %lld"), Int64(1)),
                String.localizedStringWithFormat(format("missing %lld"), Int64(2)),
                String.localizedStringWithFormat(format("unavailable %lld"), Int64(2))
            ]
        }
        XCTAssertEqual(try labels("vi"), [
            "Đang kiểm tra ảnh · Đã kiểm 1/3", "Có 1 ảnh hỏng", "2 ảnh bị mất tệp",
            "2 ảnh chưa kiểm được. Mở lại két để thử lại."
        ])
        XCTAssertEqual(try labels("en"), [
            "Checking photos · 1/3 checked", "1 damaged photo", "2 photos have missing files",
            "2 photos could not be checked. Reopen the vault to retry."
        ])
    }

    func testScanSeparatesBitFlipMissingAndTemporaryFailureOnReopen() async throws {
        let (model, _) = try await modelWithVault()
        XCTAssertNil(model.scan)
        await model.add(count: 4) { DevVaultPhoto.sample(number: $0) }
        await model.scanning?.value
        XCTAssertEqual(model.scan, ScanProgress(total: 4, checked: 4, damaged: 0, missing: 0, unavailable: 0))
        let files = model.photos.map { folder.appendingPathComponent("objects").appendingPathComponent($0.id) }
        guard files.count == 4 else { return XCTFail("Expected four synthetic photos") }
        model.close()
        var bytes = try Data(contentsOf: files[0])
        bytes[bytes.count - 1] ^= 1
        try bytes.write(to: files[0])
        try FileManager.default.removeItem(at: files[1])
        try FileManager.default.moveItem(at: files[2], to: folder.appendingPathComponent("saved-object"))
        try FileManager.default.createDirectory(at: files[2], withIntermediateDirectories: false)
        await model.open()
        await model.unlock(secret: password, isRecoveryKey: false)
        await model.scanning?.value
        XCTAssertEqual(model.scan, ScanProgress(total: 4, checked: 3, damaged: 1, missing: 1, unavailable: 1))
        XCTAssertEqual(try Data(contentsOf: files[0]), bytes)
        XCTAssertEqual(model.photos.count, 4)
        let damaged = try XCTUnwrap(model.photos.first { $0.id == files[0].lastPathComponent })
        await model.remove(damaged)
        await model.scanning?.value
        XCTAssertEqual(model.scan, ScanProgress(total: 3, checked: 2, damaged: 0, missing: 1, unavailable: 1))
        model.close()
    }

    func testScanDoesNotBlockViewingOrEditingAndLateResultCannotCrossSessions() async throws {
        let (first, _) = try await modelWithVault()
        await first.addSample()
        first.close()
        let slow = SlowVault(DevVault(root: folder.path, platform: platform), pause: .afterScan)
        let model = DevVaultModel { slow }
        await model.open()
        await model.unlock(secret: password, isRecoveryKey: false)
        let old = try XCTUnwrap(model.scanning)
        defer { slow.mayFinish.signal() }
        let waiting = await Task.detached { slow.waitUntilPaused() }.value
        XCTAssertTrue(waiting)
        XCTAssertEqual(model.scan, ScanProgress(total: 1, checked: 0, damaged: 0, missing: 0, unavailable: 0))
        XCTAssertEqual(model.scan?.checking, true)
        XCTAssertFalse(model.isBusy)
        let photo = try XCTUnwrap(model.photos.first)
        await model.view(photo)
        XCTAssertNotNil(model.viewed?.image)
        await model.addSample()
        await model.remove(photo)
        XCTAssertEqual(model.photos.count, 1)
        XCTAssertNotEqual(model.photos.first?.id, photo.id)
        model.close()
        XCTAssertNil(model.scan)
        XCTAssertFalse(slow.isUnlocked())
        await model.open()
        await model.unlock(secret: password, isRecoveryKey: false)
        await model.scanning?.value
        let expected = ScanProgress(total: 1, checked: 1, damaged: 0, missing: 0, unavailable: 0)
        XCTAssertEqual(model.scan, expected)
        slow.mayFinish.signal()
        await old.value
        XCTAssertEqual(model.scan, expected)
        model.close()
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
        _ = try vault.create(session: vault.session(), password: password)
        let original = DevVaultPhoto.sample(number: 3)
        let added = try vault.addPhoto(session: vault.session(), photo: XCTUnwrap(DevVaultPhoto.prepare(original, name: "Ảnh")))
        XCTAssertTrue(added.settled)
        XCTAssertEqual(try vault.photo(session: vault.session(), id: added.id), original)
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
        platform.refuse(.anchor, allowing: 1)
        await model.addSample()
        XCTAssertEqual(model.photos.count, 1)
        XCTAssertEqual(model.notice, "devvault.error.unsettled")
    }

    func testAnchorRefusedBeforeCommitChangesNothingAndCanRetry() async throws {
        let (model, _) = try await modelWithVault()
        platform.refuse(.anchor)
        await model.addSample()
        XCTAssertTrue(model.photos.isEmpty)
        XCTAssertEqual(model.notice, "devvault.error.other")
        platform.refuse(nil)
        await model.addSample()
        XCTAssertEqual(model.photos.count, 1)
        platform.refuse(.anchor)
        await model.remove(try XCTUnwrap(model.photos.first))
        XCTAssertEqual(model.photos.count, 1)
        XCTAssertEqual(model.notice, "devvault.error.other")
    }

    func testFactoryFailureLeavesOpeningAndCanRetry() async {
        var attempts = 0
        let model = DevVaultModel { [folder, platform] in
            attempts += 1
            if attempts == 1 { throw VaultError.Unavailable }
            return DevVault(root: folder.path, platform: platform)
        }
        await model.open()
        XCTAssertEqual(model.screen, .unavailable)
        XCTAssertNotNil(model.notice)
        XCTAssertFalse(model.isBusy)
        await model.open()
        XCTAssertEqual(model.screen, .create)
    }

    func testRemoveWithUnsavedAnchorWarnsAndUpdatesInventory() async throws {
        let (model, _) = try await modelWithVault()
        await model.addSample()
        platform.refuse(.anchor, allowing: 1)
        await model.remove(try XCTUnwrap(model.photos.first))
        XCTAssertTrue(model.photos.isEmpty)
        XCTAssertEqual(model.notice, "devvault.error.unsettled")
    }

    func testPickerBoundedReadRejectsOversizeBeforeMaterializing() throws {
        let file = folder.appendingPathComponent("fake-image")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        XCTAssertTrue(FileManager.default.createFile(atPath: file.path, contents: nil))
        let handle = try FileHandle(forWritingTo: file)
        try handle.truncate(atOffset: UInt64(DevVaultInput.maxPhotoBytes) + 1)
        try handle.close()
        XCTAssertThrowsError(try DevVaultInput.readBounded(file)) { error in
            XCTAssertEqual(error as? DevVaultInput.Failure, .tooLarge)
        }
        try Data([1, 2, 3]).write(to: file)
        XCTAssertEqual(try DevVaultInput.readBounded(file), Data([1, 2, 3]))
    }

    func testPhotoDescriptionsAreRedacted() {
        let photo = Photo(id: "fake-id-987", name: "synthetic-private-name.jpg", addedAt: 123456, byteCount: 789012)
        for text in [String(describing: photo), String(reflecting: photo),
                     String(describing: AddedPhoto(id: photo.id, settled: true)),
                     String(reflecting: NewPhoto(name: photo.name, content: Data([1, 2]), thumbnail: Data([3])))] {
            XCTAssertFalse(text.contains("fake-id-987")); XCTAssertFalse(text.contains("synthetic-private-name.jpg"))
            XCTAssertFalse(text.contains("123456")); XCTAssertFalse(text.contains("789012"))
        }
    }

    /// Kể cả khi lệnh mở đã rời luồng giao diện mà chưa tới lõi lúc app đóng.
    func testClosingWhileUnlockingLocksTheVaultItself() async throws {
        let (first, _) = try await modelWithVault()
        first.close()
        for pause in [SlowVault.Pause.beforeCore, .afterCore] {
            let vault = SlowVault(DevVault(root: folder.path, platform: platform), pause: pause)
            let model = DevVaultModel { vault }
            await model.open()
            XCTAssertEqual(model.screen, .unlock)
            let password = password
            let unlocking = Task { await model.unlock(secret: password, isRecoveryKey: false) }
            await Task.detached { vault.waitUntilStarted() }.value
            model.close()
            vault.mayFinish.signal()
            await unlocking.value
            XCTAssertEqual(model.screen, .closed)
            XCTAssertTrue(model.photos.isEmpty)
            XCTAssertFalse(vault.isUnlocked(), "\(pause)")
        }
    }

    func testReopeningDuringAnImportDropsTheRestOfTheBatch() async throws {
        let (model, _) = try await modelWithVault()
        let password = password
        let loads = Counter()
        await model.add(count: 3) { index in
            loads.add()
            if index == 1 {
                await model.close()
                await model.open()
                await model.unlock(secret: password, isRecoveryKey: false)
            }
            return DevVaultPhoto.sample(number: index)
        }
        XCTAssertEqual(loads.value, 2)
        XCTAssertEqual(model.screen, .photos)
        XCTAssertEqual(model.photos.count, 1)
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var value: Int { lock.withLock { count } }
    func add() { lock.withLock { count += 1 } }
}

private extension SlowVault {
    func waitUntilStarted() { started.wait() }
}
#endif
