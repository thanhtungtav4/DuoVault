#if DEBUG && os(macOS) && DEV_VAULT_HOST_TEST
import Foundation

@main
private enum InputFixture {
    static func main() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("synthetic")
        let tiny = Data([1, 2, 3])
        try tiny.write(to: file)
        guard try DevVaultInput.readBounded(file) == tiny else { throw DevVaultInput.Failure.invalid }
        let link = folder.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        do { _ = try DevVaultInput.readBounded(link); throw FixtureFailure.accepted } catch DevVaultInput.Failure.invalid { }
        let handle = try FileHandle(forWritingTo: file)
        try handle.truncate(atOffset: UInt64(DevVaultInput.maxPhotoBytes) + 1)
        try handle.close()
        do { _ = try DevVaultInput.readBounded(file); throw FixtureFailure.accepted } catch DevVaultInput.Failure.tooLarge { }
        let boundary = try FileHandle(forWritingTo: file)
        try boundary.truncate(atOffset: UInt64(DevVaultInput.maxPhotoBytes))
        try boundary.close()
        guard try DevVaultInput.readBounded(file).count == DevVaultInput.maxPhotoBytes else { throw DevVaultInput.Failure.invalid }
        try Data().write(to: file)
        do { _ = try DevVaultInput.readBounded(file); throw FixtureFailure.accepted } catch DevVaultInput.Failure.invalid { }
        print("Bounded picker input host: 5/5")
    }
    private enum FixtureFailure: Error { case accepted }
}
#endif
