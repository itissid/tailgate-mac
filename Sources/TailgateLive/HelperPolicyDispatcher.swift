import Foundation

/// One dispatcher per authenticated XPC connection. The installer/legacy admission
/// checks are helper-owned closures, never caller-provided claims or wire fields.
@MainActor public final class HelperPolicyDispatcher: HelperXPCHandling {
    public typealias WriteAdmission = @MainActor (HelperXPCOperation) throws -> Void
    /// A production provisioner must enforce this guard at every protected-write
    /// boundary, including after local key/biometric enrollment. A before/after
    /// wrapper around the current multi-write configure path is NOT sufficient.
    public typealias GuardedProvisioner = @MainActor (HelperSetupPayload, @escaping @MainActor () throws -> Void) throws -> Void

    private let controller: LiveController
    private let admitWrite: WriteAdmission
    private let provision: GuardedProvisioner?
    private var session: HelperPolicySession?
    private var admittedContext: HelperXPCContext?
    private var activeMutation: HelperXPCOperation?
    private var requestIDs = Set<UUID>()
    private var busy = false
    private var invalidated = false

    /// Defaults deny *both* setup and policy writes. Production must supply
    /// independently verified fresh-install/cutover admission and a provisioner
    /// with per-write guards. This initializer creates no authority or store.
    public init(controller: LiveController,
                writeAdmission: @escaping WriteAdmission = { _ in throw HelperXPCFailure.rejected },
                provision: GuardedProvisioner? = nil) {
        self.controller = controller
        admitWrite = writeAdmission
        self.provision = provision
    }

    public func connectionInvalidated() {
        invalidated = true
        session?.close()
        session = nil
        admittedContext = nil
    }

    private func assertContext(_ context: HelperXPCContext) throws {
        guard !invalidated, !Task.isCancelled else {
            connectionInvalidated()
            throw HelperXPCFailure.staleGeneration
        }
        if let admittedContext {
            guard context.sessionID == admittedContext.sessionID,
                  context.generation == admittedContext.generation else {
                connectionInvalidated()
                throw HelperXPCFailure.staleGeneration
            }
        }
        do { try context.assertCurrent() }
        catch {
            connectionInvalidated()
            throw HelperXPCFailure.staleGeneration
        }
    }
    private func assertOperation(_ context: HelperXPCContext) throws {
        try assertContext(context)
        if let activeMutation {
            do { try admitWrite(activeMutation) }
            catch { throw HelperXPCFailure.rejected }
            // Admission may perform synchronous trusted inspection. A peer which
            // became invalid meanwhile cannot continue on its earlier check.
            try assertContext(context)
        }
    }
    private func bind(_ context: HelperXPCContext) throws -> HelperPolicySession {
        try assertContext(context)
        if let session { return session }
        admittedContext = context
        let created = HelperPolicySession(controller: controller, validateSession: { [weak self] in
            guard let self else { throw HelperXPCFailure.staleGeneration }
            try self.assertOperation(context)
        })
        session = created
        return created
    }

    public func handle(_ request: HelperXPCRequest, context: HelperXPCContext) async throws -> Data {
        do {
            try assertContext(context)
            guard request.version == 1, request.generation == context.generation else {
                connectionInvalidated()
                throw HelperXPCFailure.staleGeneration
            }
            guard !busy else { throw HelperXPCFailure.busy }
            guard requestIDs.count < 4096, requestIDs.insert(request.id).inserted else { throw HelperXPCFailure.rejected }
            let input = try HelperOperationPayloadCodec.decodeInput(request.payload, for: request.operation)
            let session = try bind(context)
            busy = true
            defer { busy = false; activeMutation = nil }
            let output: HelperOperationOutput
            switch (request.operation, input) {
            case (.status, .none):
                do { output = .status(try session.configured() ? .configured : .notConfigured) }
                catch { output = .status(Self.setupStatus(error)) }
            case (.configure, .configure(let setup)):
                activeMutation = .configure
                try assertOperation(context)
                guard let provision else { throw HelperXPCFailure.rejected }
                try provision(setup, { [weak self] in
                    guard let self else { throw HelperXPCFailure.staleGeneration }
                    try self.assertOperation(context)
                })
                try assertOperation(context)
                output = .none
            case (.example, .none): output = .example(try session.exampleProposal())
            case (.prepareProposal, .proposal(let proposal)): output = .review(try await session.prepare(.json(proposal)))
            case (.prepareHandoff, .handoff(let handoff)): output = .review(try await session.prepare(.handoff(handoff)))
            case (.approvePolicy, .approval(let approval)):
                activeMutation = .approvePolicy
                try assertOperation(context)
                let result = try await session.approve(approval)
                guard result == Self.appliedResult else { throw HelperXPCFailure.rejected }
                output = .policyWrite(.policyApplied)
            case (.reconcile, .none):
                output = .reconciliation(try Self.observation(sessionResult: await session.reconcile()))
            case (.discard, .none): session.discard(); output = .none
            case (.close, .none):
                // Validate before disposing; no operation can revive this instance.
                try assertContext(context)
                connectionInvalidated()
                return try HelperOperationPayloadCodec.encodeOutput(.none, for: .close)
            default: throw HelperXPCFailure.rejected // Includes every lookup verb.
            }
            try assertOperation(context)
            return try HelperOperationPayloadCodec.encodeOutput(output, for: request.operation)
        } catch {
            // Only a closed transport enum can leave the dispatch seam. A handler
            // failure cannot echo credentials, underlying errors, records or URLs.
            if let failure = error as? HelperXPCFailure { throw failure }
            if (error as? LiveFailure) == .obsolete { throw HelperXPCFailure.staleGeneration }
            if (error as? LiveFailure) == .busy { throw HelperXPCFailure.busy }
            // A submitted write whose outcome is unknown is not a rejection. The
            // controller retains its durable block; the wire says unconfirmed
            // completion and must not invite an automatic resend.
            if (error as? LiveFailure) == .unknown { throw HelperXPCFailure.unavailable }
            throw HelperXPCFailure.rejected
        }
    }

    private static func setupStatus(_ error: Error) -> HelperSetupStatus {
        if let saved = error as? SavedSetupReadFailure {
            switch saved.category {
            case .storeRead, .unconfirmed: return .storeUnavailable
            case .authorityIntegrity: return .integrityUnverified
            case .configurationEncoding, .configurationValidation: return .invalidConfiguration
            }
        }
        return .storeUnavailable // Unknown is never reported as notConfigured.
    }
    // Existing controller strings are adapted only by exact closed matches. Never
    // infer success from a substring, raw Error text, or an arbitrary response.
    private static let appliedResult = "Policy write confirmed. No key was issued. No device was enrolled or tagged, and device reachability was not verified."
    private static func observation(sessionResult: String) throws -> HelperPolicyObservation {
        let endings = [" No outstanding write lock. No changes made.", " An unresolved journal entry still blocks writes. Inspect the authoritative audit trail; no automatic retry, unlock, or rollback."]
        for ending in endings {
            switch sessionResult {
            case "Current policy matches the candidate." + ending: return .matchesCandidate
            case "Current policy matches the prior policy." + ending: return .matchesPrior
            case "Current policy matches neither recorded hash." + ending: return .matchesNeither
            default: continue
            }
        }
        throw HelperXPCFailure.rejected
    }
}
