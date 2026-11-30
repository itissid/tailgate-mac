import Foundation

/// Bundle ID selects a verifier, never grants authority. There is intentionally no
/// fallback from a failed Developer ID check, no CLI override and no environment flag.
@MainActor enum AuthoritySelector {
    static func open() throws -> any LocalTrust & LookupTrust {
        if Bundle.main.bundleIdentifier == "dev.tailgate.local-review" { return try PilotAuthority() }
        return try MacTrust()
    }
}
