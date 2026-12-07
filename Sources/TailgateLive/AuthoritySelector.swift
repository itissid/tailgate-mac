import Foundation

/// Bundle ID selects a verifier, never grants authority. Local UI clients must
/// use authenticated XPC; the helper uses its private runtime factory. Neither
/// may fall back to the old pilot records or Developer ID authority.
@MainActor enum AuthoritySelector {
    static func open() throws -> any LocalTrust & LookupTrust {
        try open(bundleIdentifier: Bundle.main.bundleIdentifier, developerID: { try MacTrust() })
    }

    // Pure injected selection seam. It never grants a local authority and cannot
    // be reached through IPC, a runtime flag, or caller-supplied bundle metadata.
    static func open(bundleIdentifier: String?,
                     developerID: () throws -> any LocalTrust & LookupTrust) throws -> any LocalTrust & LookupTrust {
        guard bundleIdentifier != HelperXPCPin.Role.ui.rawValue,
              bundleIdentifier != HelperXPCPin.Role.authority.rawValue else { throw MacTrustError.untrustedApplication }
        return try developerID() // MacTrust still verifies its real running process.
    }
}
