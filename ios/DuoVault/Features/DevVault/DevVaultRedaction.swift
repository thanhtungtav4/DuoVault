#if DEBUG && (targetEnvironment(simulator) || (os(macOS) && DEV_VAULT_HOST_TEST))
// UniFFI Swift records otherwise fall back to reflection, including photo
// names, IDs, plaintext buffers and related metadata. Redact both spellings.
extension Photo: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "Photo(<redacted>)" }
    public var debugDescription: String { description }
}
extension AddedPhoto: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "AddedPhoto(<redacted>)" }
    public var debugDescription: String { description }
}
extension NewPhoto: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { "NewPhoto(<redacted>)" }
    public var debugDescription: String { description }
}
#endif
