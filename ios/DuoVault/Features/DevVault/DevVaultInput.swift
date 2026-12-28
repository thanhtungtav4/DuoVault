#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_VAULT_HOST_TEST))
import Foundation

/// Limit before materializing picker bytes in the app. No app-created
/// plaintext file: the system's Transferable provider supplies the URL.
/// The provider/OS may have its own temporary file (not proved otherwise).
enum DevVaultInput {
    static let maxPhotoBytes = 64 * 1024 * 1024
    enum Failure: Error, Equatable { case invalid, tooLarge }

    static func readBounded(_ url: URL) throws -> Data {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else { throw Failure.invalid }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        // Check the actual opened handle before allocating a content buffer.
        let size = try file.seekToEnd()
        guard size > 0 else { throw Failure.invalid }
        guard size <= UInt64(maxPhotoBytes) else { throw Failure.tooLarge }
        try file.seek(toOffset: 0)
        let expected = Int(size)
        var content = Data(capacity: expected)
        while content.count < expected {
            let remaining = expected - content.count
            guard let block = try file.read(upToCount: min(remaining, 1024 * 1024)), !block.isEmpty else {
                throw Failure.invalid
            }
            content.append(block)
        }
        // No appended byte is accepted, even if the provider's file grew
        // after checking size; the probe never expands the content buffer.
        guard try file.read(upToCount: 1)?.isEmpty ?? true else { throw Failure.tooLarge }
        return content
    }
}
#endif
