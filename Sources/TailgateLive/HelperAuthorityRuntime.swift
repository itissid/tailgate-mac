import Foundation

/// Service bootstrap for the local no-fee authority. Merely installing valid
/// signed code is not proof of a clean legacy handoff. Until such an issuer
/// exists, production answers a closed blocked status and constructs NO store,
/// approval key, controller or network client.
public enum HelperAuthorityRuntime {
    public static func listenerDelegate() -> HelperXPCListenerDelegate {
        let source = HelperInstallSnapshot.source(for: .authority)
        return HelperXPCListenerDelegate(source: source) {
            try blockedHandler(source: source)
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

    @MainActor static func blockedHandler(source: @escaping HelperXPCSnapshotSource) throws -> any HelperXPCHandling {
        try resolve(source: source) { snapshot in
            HelperBlockedAuthorityHandler(snapshot: snapshot, source: source)
        }
    }

    /// Internal construction adapter for the eventual reviewed admission path.
    /// It is deliberately NOT called by bootstrap or selected by a wire verb.
    /// Keys are helper-local and cannot cross XPC. Construction validates the
    /// exact installed helper before creating storage; it does not open Keychain.
    @MainActor static func makeController(keys: any PilotAuthorityKeys) throws -> LiveController {
        let source = HelperInstallSnapshot.source(for: .authority)
        _ = try source()
        let items = try PilotItems(helperSource: source)
        let authority = PilotAuthority(items: items, keys: keys)
        return LiveController(trust: authority, makeAPI: { try TailnetAPI(tailnet: $0) }, clock: { .now })
    }
}

/// No backend exists in this handler: even a valid client cannot trigger a saved
/// record read, provisioning, biometric prompt, policy fetch or write. Never say
/// notConfigured merely because this helper has no admitted setup yet.
@MainActor private final class HelperBlockedAuthorityHandler: HelperXPCHandling {
    private let snapshot: HelperXPCSnapshot
    private let source: HelperXPCSnapshotSource
    private var boundSession: UUID?
    private var invalidated = false

    init(snapshot: HelperXPCSnapshot, source: @escaping HelperXPCSnapshotSource) {
        self.snapshot = snapshot
        self.source = source
    }

    func handle(_ request: HelperXPCRequest, context: HelperXPCContext) async throws -> Data {
        do {
            guard !invalidated, !Task.isCancelled, request.version == 1,
                  request.generation == snapshot.generation,
                  context.generation == snapshot.generation,
                  boundSession == nil || boundSession == context.sessionID else { throw HelperXPCFailure.staleGeneration }
            try context.assertCurrent()
            guard try source() == snapshot else { throw HelperXPCFailure.staleGeneration }
        } catch {
            connectionInvalidated()
            throw HelperXPCFailure.staleGeneration
        }
        boundSession = context.sessionID
        // This validates the closed verb-specific grammar but grants no authority.
        _ = try HelperOperationPayloadCodec.decodeInput(request.payload, for: request.operation)
        switch request.operation {
        case .status:
            return try HelperOperationPayloadCodec.encodeOutput(.status(.legacyBlocked), for: .status)
        case .discard:
            return try HelperOperationPayloadCodec.encodeOutput(.none, for: .discard)
        case .close:
            connectionInvalidated()
            return try HelperOperationPayloadCodec.encodeOutput(.none, for: .close)
        default:
            throw HelperXPCFailure.rejected
        }
    }

    func connectionInvalidated() {
        invalidated = true
        boundSession = nil
    }
}
