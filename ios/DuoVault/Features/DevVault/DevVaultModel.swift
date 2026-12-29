#if DEBUG && targetEnvironment(simulator)
import SwiftUI

extension ScanProgress {
    var checking: Bool { checked + unavailable < total }
}

/// Két thử: ảnh giả được mã hóa thật bằng lõi Rust. Tách khỏi khung demo và không
/// đổi trạng thái khóa của nó.
@MainActor
final class DevVaultModel: ObservableObject {
    enum Screen: Equatable, CustomDebugStringConvertible {
        case closed
        case opening
        case unavailable
        case create
        /// Hiện đúng một lần, ngay sau khi tạo két.
        case recoveryKey(String)
        case unlock
        case photos
        var debugDescription: String {
            switch self {
            case .closed: "closed"
            case .opening: "opening"
            case .unavailable: "unavailable"
            case .create: "create"
            case .recoveryKey: "recoveryKey(<redacted>)"
            case .unlock: "unlock"
            case .photos: "photos"
            }
        }
    }

    struct Viewed: Equatable, CustomDebugStringConvertible {
        let photo: Photo
        /// `nil` khi còn đang giải mã.
        var image: UIImage?
        var debugDescription: String { "Viewed(<redacted>)" }
    }

    static let minimumPasswordLength = 8

    @Published private(set) var screen: Screen = .closed
    @Published private(set) var photos: [Photo] = []
    @Published private(set) var thumbnails: [String: UIImage] = [:]
    @Published private(set) var viewed: Viewed?
    @Published private(set) var isBusy = false
    @Published private(set) var isReadOnly = false
    @Published private(set) var scan: ScanProgress?
    @Published private(set) var unreadableAtOpen = false
    @Published private(set) var notice: LocalizedStringKey?

    var isVisible: Bool { screen != .closed }

    private let makeVault: @MainActor () throws -> any DevVaultProtocol
    private var vault: (any DevVaultProtocol)?
    /// Đổi mỗi lần đóng: kết quả của lần mở trước không được hiện lên lần sau.
    private var session = 0
    /// Phiên của lõi, lấy lúc mở. Việc rời luồng giao diện mà tới lõi sau khi đã
    /// khóa thì mang số cũ và bị từ chối.
    private var vaultSession: UInt64 = 0
    private(set) var scanning: Task<Void, Never>?
    private var inventory = 0

    init(makeVault: @escaping @MainActor () throws -> any DevVaultProtocol = { try DevVault.onThisDevice() }) {
        self.makeVault = makeVault
    }

    func open() async {
        guard screen == .closed || screen == .unavailable else { return }
        let started = session
        screen = .opening
        notice = nil
        do {
            let vault = try vault ?? makeVault()
            self.vault = vault
            vaultSession = vault.session()
        } catch {
            notice = Self.explain(error)
            screen = .unavailable
            return
        }
        let exists = await run({ vault, _ in try vault.exists() })
        guard started == session, screen == .opening else { return }
        if let exists {
            screen = exists ? .unlock : .create
        } else {
            vault?.lock()
            vault = nil
            screen = .unavailable
        }
    }

    /// Khóa và quên mọi thứ đang hiện. Gọi khi app vào nền; không đợi đĩa.
    func close() {
        guard screen != .closed else { return }
        session += 1
        vault?.lock()
        scanning?.cancel()
        scanning = nil
        scan = nil
        unreadableAtOpen = false
        screen = .closed
        photos = []
        thumbnails = [:]
        viewed = nil
        isBusy = false
        isReadOnly = false
        notice = nil
    }

    func create(password: String, confirmation: String) async {
        guard screen == .create else { return }
        guard password.count >= Self.minimumPasswordLength else {
            notice = "devvault.error.short"
            return
        }
        guard password == confirmation else {
            notice = "devvault.error.mismatch"
            return
        }
        if let recovery = await run({ try $0.create(session: $1, password: password) }) {
            screen = .recoveryKey(recovery)
        }
    }

    func recoveryKeySaved() async {
        guard case .recoveryKey = screen else { return }
        await showPhotos()
    }

    func unlock(secret: String, isRecoveryKey: Bool) async {
        guard screen == .unlock else { return }
        let opened = await run {
            isRecoveryKey
                ? try $0.unlockWithRecovery(session: $1, recoveryKey: secret)
                : try $0.unlock(session: $1, password: secret)
        }
        guard let opened else { return }
        isReadOnly = opened.readOnly
        unreadableAtOpen = opened.unreadableFiles > 0
        let started = session
        await showPhotos()
        guard started == session else { return }
        if opened.readOnly {
            notice = "devvault.readonly"
        }
    }

    /// `load` trả từng ảnh một để không giữ cả loạt ảnh gốc trong bộ nhớ.
    func add(count: Int, load: @escaping @Sendable (Int) async -> Data?) async {
        guard screen == .photos, !isReadOnly else { return }
        // Một phiên cho cả loạt: khóa rồi mở lại giữa chừng thì phần còn lại bỏ.
        let started = session
        for index in 0..<count {
            let name = String(localized: "devvault.photo.name \(photos.count + 1)")
            isBusy = true
            let photo = await Task.detached {
                await load(index).flatMap { DevVaultPhoto.prepare($0, name: name) }
            }.value
            guard started == session else { return }
            isBusy = false
            guard let photo else {
                notice = "devvault.error.unreadable"
                return
            }
            guard let added = await run({ try $0.addPhoto(session: $1, photo: photo) }) else { return }
            await showPhotos()
            guard started == session else { return }
            if !added.settled { notice = "devvault.error.unsettled" }
        }
    }

    func addSample() async {
        let number = photos.count
        await add(count: 1) { _ in DevVaultPhoto.sample(number: number) }
    }

    func view(_ photo: Photo) async {
        guard screen == .photos, viewed == nil, !isBusy else { return }
        viewed = Viewed(photo: photo, image: nil)
        let started = session
        let image = await run { vault, session -> UIImage? in
            DevVaultPhoto.downsample(try vault.photo(session: session, id: photo.id), maxPixels: DevVaultPhoto.viewerPixels)
        }
        guard started == session, viewed?.photo == photo else { return }
        if let image = image ?? nil {
            viewed?.image = image
        } else {
            viewed = nil
            if notice == nil { notice = "devvault.error.Damaged" }
        }
    }

    func closeViewer() {
        viewed = nil
    }

    func remove(_ photo: Photo) async {
        guard screen == .photos, !isReadOnly else { return }
        let started = session
        guard let removed = await run({ try $0.remove(session: $1, id: photo.id) }) else { return }
        viewed = nil
        thumbnails[photo.id] = nil
        await showPhotos()
        guard started == session else { return }
        if !removed.settled { notice = "devvault.error.unsettled" }
    }

    private func showPhotos() async {
        guard let photos = await run({ try $0.photos(session: $1) }) else { return }
        self.photos = photos
        inventory += 1
        let version = inventory
        scan = photos.isEmpty ? nil : ScanProgress(total: UInt64(photos.count), checked: 0, damaged: 0, missing: 0, unavailable: 0)
        screen = .photos
        if scan != nil, scanning == nil {
            scanning = Task { [weak self] in await self?.scanPhotos() }
        }
        let missing = photos.map(\.id).filter { thumbnails[$0] == nil }
        for id in missing {
            let started = session
            let small = await background {
                UIImage(data: try $0.thumbnail(session: $1, id: id))
            }
            guard started == session, version == inventory else { return }
            // Một ảnh hỏng không được giấu những ảnh còn lại.
            if case .success(let image) = small { thumbnails[id] = image }
        }
    }

    /// Không chiếm isBusy và không thay cảnh báo của thao tác khác.
    private func scanPhotos() async {
        guard let vault, !Task.isCancelled else { return }
        let started = session
        let token = vaultSession
        defer { if started == session { scanning = nil } }
        while let previous = scan, previous.checking {
            let version = inventory
            let result = await Task.detached(priority: .utility) {
                Result { try vault.scanStep(session: token) }
            }.value
            guard started == session, !Task.isCancelled else { return }
            // Lõi đã cập nhật hàng đợi. Không hiện số đếm của danh sách cũ.
            guard version == inventory else { continue }
            switch result {
            case .success(let progress):
                guard progress.total == previous.total else { return }
                scan = progress
            case .failure(VaultError.Locked):
                return
            case .failure:
                var partial = previous
                partial.unavailable = previous.total - previous.checked
                scan = partial
                return
            }
        }
    }

    /// Chạy ngoài luồng giao diện. `nil` khi lỗi, hoặc khi két đã đóng trong lúc chờ.
    private func run<T: Sendable>(_ work: @escaping @Sendable (any DevVaultProtocol, UInt64) throws -> T) async -> T? {
        guard !isBusy else { return nil }
        let started = session
        isBusy = true
        notice = nil
        let result = await background(work)
        guard started == session else { return nil }
        isBusy = false
        switch result {
        case .success(let value):
            return value
        case .failure(let error):
            notice = Self.explain(error)
            return nil
        }
    }

    private func background<T: Sendable>(
        _ work: @escaping @Sendable (any DevVaultProtocol, UInt64) throws -> T
    ) async -> Result<T, any Error> {
        guard let vault else { return .failure(VaultError.Locked) }
        let session = vaultSession
        return await Task.detached(priority: .userInitiated) { Result { try work(vault, session) } }.value
    }

    private static func explain(_ error: any Error) -> LocalizedStringKey {
        switch error as? VaultError {
        case .WrongPassword: "devvault.error.WrongPassword"
        case .StorageFull: "devvault.error.StorageFull"
        case .Damaged, .NotFound: "devvault.error.Damaged"
        case .RolledBack: "devvault.error.RolledBack"
        case .DeviceKeysMissing: "devvault.error.DeviceKeysMissing"
        case .ReopenRequired: "devvault.error.ReopenRequired"
        case .InvalidInput: "devvault.error.InvalidInput"
        case .ReadOnly: "devvault.readonly"
        default: "devvault.error.other"
        }
    }
}
#endif
