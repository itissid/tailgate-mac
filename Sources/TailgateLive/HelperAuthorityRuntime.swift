import Foundation

/// Fresh-entry, read-only production bootstrap. This is not a legacy handoff:
/// it cannot sign or dispatch policy writes, regardless of prior write history.
/// An authenticated operator can save one immutable helper-owned setup and
/// explicitly check reader access. Old credentials and journals remain untouched.
public enum HelperAuthorityRuntime {
    public static func listenerDelegate() -> HelperXPCListenerDelegate {
        let source = HelperInstallSnapshot.source(for: .authority)
        return HelperXPCListenerDelegate(source: source) {
            try readerHandler(source: source)
        }
    }

    // The listener calls this factory only for the first well-formed request from
    // an authenticated peer. Pin failures precede the resolver, even in tests.
    @MainActor static func resolve(source: HelperXPCSnapshotSource,
                                  handler: (HelperXPCSnapshot) throws -> any HelperXPCHandling) throws -> any HelperXPCHandling {
        let snapshot: HelperXPCSnapshot
        do { snapshot = try source() }
        catch { throw HelperXPCFailure.untrusted }
        return try handler(snapshot)
    }

    /// Resolved only after peer authentication. Storage construction verifies the
    /// helper identity but does not open Keychain; only explicit status/save/read
    /// operations address the new helper-only immutable setup slot.
    @MainActor static func readerHandler(source: @escaping HelperXPCSnapshotSource) throws -> any HelperXPCHandling {
        try resolve(source: source) { snapshot in
            let setup = HelperReaderSetup(items: try PilotItems(helperSource: source))
            return HelperReaderAuthorityHandler(snapshot: snapshot, source: source, setup: setup) { tailnet, credential, validate in
                let api = try TailnetAPI(tailnet: tailnet, validateReaderSession: validate)
                _ = try await api.getPolicy(using: credential)
            }
        }
    }
}
