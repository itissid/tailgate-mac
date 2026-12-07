import Foundation

/// Operator-only diagnostic created while opening the signed app's live session.
/// Carries only closed categories, never a record name, value or underlying error.
/// Normal load/sign/write operations retain their existing coarse error contract.
public struct SavedSetupReadFailure: Error, LocalizedError, Equatable {
    enum Category: Equatable {
        case storeRead, authorityIntegrity, configurationEncoding, configurationValidation, unconfirmed
    }
    let category: Category
    private let detail: String?

    private init(_ category: Category, detail: String? = nil) {
        self.category = category
        self.detail = detail
    }

    static func store(_ diagnostic: PilotStoreDiagnostic?) -> Self {
        // suffix is constructed only from fixed enums and an OSStatus allowlist.
        guard let diagnostic else { return .init(.storeRead) }
        let hint: String
        if diagnostic.applicationDidNotMatch {
            hint = "The stored application authorization did not match the installed app. "
        } else if diagnostic.accessWasDenied {
            hint = "Protected-store access was denied or required interaction. "
        } else {
            hint = ""
        }
        return .init(.storeRead, detail: hint + "Diagnostic: " + diagnostic.suffix + ".")
    }
    static let authority = Self(.authorityIntegrity)
    static let encoding = Self(.configurationEncoding)
    static let unconfirmed = Self(.unconfirmed)
    static func validation(_ error: Error) -> Self {
        let detail: String?
        switch error as? LiveFailure {
        case .setupTailnet?, .setupVM?, .setupSource?, .setupNodeKey?,
             .setupReadIDLength?, .setupReadIDCharacters?, .setupReadSecretLength?, .setupReadSecretCharacters?,
             .setupWriteIDLength?, .setupWriteIDCharacters?, .setupWriteSecretLength?, .setupWriteSecretCharacters?,
             .setupSameIDs?, .setupSameSecrets?: detail = (error as? LiveFailure)?.rawValue
        default: detail = nil
        }
        return .init(.configurationValidation, detail: detail)
    }

    public var errorDescription: String? {
        let message: String
        switch category {
        case .storeRead:
            message = "Saved setup: protected-store read was not confirmed."
                + (detail.map { " " + $0 } ?? " The access or store check failed without a detailed store diagnostic.")
                + " This is not proof that setup is missing."
        case .authorityIntegrity:
            message = "Saved setup: local authority or journal integrity could not be verified. Protected records may be incomplete or inconsistent; this is not proof that setup is missing."
        case .configurationEncoding:
            message = "Saved setup: its stored encoding could not be decoded. This is not a Tailscale credential rejection."
        case .configurationValidation:
            message = "Saved setup: local validation failed."
                + (detail.map { " " + $0 } ?? " The saved fields are outside supported bounds.")
                + " No Tailscale request was made."
        case .unconfirmed:
            message = "Saved setup: the local read could not be classified safely. Presence and completeness remain unconfirmed."
        }
        return message + " No saved records were changed. Do not delete or overwrite protected setup."
    }
}

/// Side-channel snapshot of the failed *existing* read, not a diagnostic read API.
@MainActor protocol SavedSetupReadDiagnosing {
    var savedSetupReadFailure: SavedSetupReadFailure? { get }
}

@MainActor protocol PilotStoreDiagnosticProviding {
    var savedSetupStoreDiagnostic: PilotStoreDiagnostic { get }
}
extension PilotItems: PilotStoreDiagnosticProviding {
    var savedSetupStoreDiagnostic: PilotStoreDiagnostic { diagnostic }
}
