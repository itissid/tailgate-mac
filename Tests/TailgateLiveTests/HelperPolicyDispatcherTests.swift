import CryptoKit
import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

// Dispatch integration only. Real codecs/controller/session; disposable in-memory
// trust and HTTP adapter, no XPC daemon, Keychain, biometric prompt or network.
private struct DispatcherPrivateError: Error, CustomStringConvertible {
    var description: String { "synthetic-private-error-must-not-cross-XPC" }
}
@MainActor private final class DispatcherEpoch {
    let id = UUID()
    let generation = "00000000000000000001"
    var active = true
    var admitted = true
    var admissionCalls = 0
    var context: HelperXPCContext {
        HelperXPCContext(sessionID: id, generation: generation) { [self] in
            guard active else { throw DispatcherPrivateError() }
        }
    }
    func admission(_ op: HelperXPCOperation) throws {
        admissionCalls += 1
        guard admitted, op == .configure || op == .approvePolicy else { throw DispatcherPrivateError() }
    }
}
@MainActor private final class DispatcherTrust: LocalTrust {
    var slots: [String: Data] = [:]
    var signed: [Data] = []
    var reservations: [UUID: Data] = [:]
    var outcomes: [UUID: String] = [:]
    var active: UUID?
    var mutations = 0
    var checkMutation: (() throws -> Void)?
    var onSign: (() -> Void)?
    var loadError: Error?
    func store(slot: String, value: Data) throws {
        try checkMutation?()
        if slot == "configuration", slots[slot] != nil { throw MacTrustError.alreadyProvisioned }
        mutations += 1; slots[slot] = value
    }
    func load(slot: String) throws -> Data {
        if let loadError { throw loadError }
        guard let value = slots[slot] else { throw MacTrustError.missing }; return value
    }
    func sign(message: Data, reason: String) async throws -> Data { signed.append(message); onSign?(); return message }
    func verify(message: Data, signature: Data) throws { #expect(message == signature) }
    func reserveIntent(id: UUID, digest: Data) throws { reservations[id] = digest; active = id }
    func finishIntent(id: UUID, outcome: String) throws { outcomes[id] = outcome; if outcome != "unknown" { active = nil } }
    func assertNoUnresolvedIntents() throws { if active != nil { throw MacTrustError.unresolvedIntent } }
    func unresolvedID() throws -> UUID? { active }
    func unresolvedDigest() throws -> Data? { active.flatMap { reservations[$0] } }
    func hasApplied(id: UUID, digest: Data) throws -> Bool { outcomes[id] == "applied" && reservations[id] == digest }
}
@MainActor private final class DispatcherAPI: LiveAPI {
    var policy = PolicySnapshot(bytes: Compiler.fixturePolicy, etag: "\"dispatch-before\"")
    var reads = 0, validations = 0, wireWrites = 0
    var onToken: (() -> Void)?
    var unknown = false
    func getPolicy(using: OAuthCredential) async throws -> PolicySnapshot { reads += 1; return policy }
    func devices(using: OAuthCredential) async throws -> [TailnetDevice] { [] }
    func validate(_ candidate: Data, using: OAuthCredential) async throws { validations += 1 }
    func apply(_ candidate: Data, ifMatch: String, using: OAuthCredential, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> PolicySnapshot {
        onToken?()
        do { try beforeDispatch() } catch { throw TailnetAPIError.notDispatched }
        wireWrites += 1
        if unknown { throw TailnetAPIError.outcomeUnknown }
        #expect(ifMatch == policy.etag)
        policy = PolicySnapshot(bytes: candidate, etag: "\"dispatch-after\"")
        return policy
    }
}
@MainActor struct HelperPolicyDispatcherTests {
    private var setup: HelperSetupPayload {
        .init(tailnet: "dispatch.invalid", proposalLabel: "demo-vm", sourceTag: "tag:demo-client",
              readClientID: "fixture-reader", readSecret: "fixture-reader-material",
              writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
    }
    private func controller(_ trust: DispatcherTrust, _ api: DispatcherAPI) -> LiveController {
        LiveController(trust: trust, makeAPI: { _ in api }, clock: { .now })
    }
    private func provisioner(_ controller: LiveController, trust: DispatcherTrust) -> HelperPolicyDispatcher.GuardedProvisioner {
        { setup, check in
            try check()
            trust.checkMutation = check
            defer { trust.checkMutation = nil }
            try controller.configure(tailnet: setup.tailnet, vm: setup.proposalLabel, source: setup.sourceTag,
                                     readClientID: setup.readClientID, readSecret: setup.readSecret,
                                     writeClientID: setup.writeClientID, writeSecret: setup.writeSecret)
            try check()
        }
    }
    // Exercise canonical wire decoding before dispatch and validate output by verb.
    private func call(_ dispatcher: HelperPolicyDispatcher, _ epoch: DispatcherEpoch,
                      _ op: HelperXPCOperation, _ input: HelperOperationInput = .none,
                      id: UUID = UUID()) async throws -> HelperOperationOutput {
        let request = HelperXPCRequest(id: id, generation: epoch.generation, operation: op,
                                      payload: try HelperOperationPayloadCodec.encodeInput(input, for: op))
        let decoded = try HelperXPCCodec.request(HelperXPCCodec.encode(request))
        let bytes = try await dispatcher.handle(decoded, context: epoch.context)
        return try HelperOperationPayloadCodec.decodeOutput(bytes, for: op)
    }
    private func configured(_ trust: DispatcherTrust, _ api: DispatcherAPI, _ epoch: DispatcherEpoch) async throws -> HelperPolicyDispatcher {
        let c = controller(trust, api)
        let d = HelperPolicyDispatcher(controller: c, writeAdmission: epoch.admission, provision: provisioner(c, trust: trust))
        guard case .none = try await call(d, epoch, .configure, .configure(setup)) else { Issue.record("Expected empty provisioning ack"); return d }
        return d
    }
    private func prepare(_ d: HelperPolicyDispatcher, _ epoch: DispatcherEpoch) async throws -> HelperPolicyReview {
        let output = try await call(d, epoch, .prepareProposal, .proposal(Compiler.example))
        guard case .review(let review) = output else { throw HelperXPCFailure.invalidMessage }; return review
    }
    private func approve(_ review: HelperPolicyReview) -> HelperOperationInput {
        .approval(.init(handle: review.handle, displayedFingerprint: review.fingerprint))
    }
    @Test func canonicalWireConfigPrepareApproveOnceAndReadbackUseOnlyTypedReplies() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = try await configured(t, api, epoch)
        guard case .status(.configured) = try await call(d, epoch, .status) else { Issue.record("Expected configured status"); return }
        let review = try await prepare(d, epoch)
        guard case .policyWrite(.policyApplied) = try await call(d, epoch, .approvePolicy, approve(review)) else { Issue.record("Expected policy-only result"); return }
        #expect(t.signed == [review.reviewBytes] && api.wireWrites == 1)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .approvePolicy, approve(review)) }
        guard case .reconciliation(.matchesCandidate) = try await call(d, epoch, .reconcile) else { Issue.record("Expected read-only observation"); return }
        #expect(api.wireWrites == 1 && t.active == nil)
        #expect(epoch.admissionCalls > 2)
        let encoded = String(decoding: try HelperOperationPayloadCodec.encodeOutput(.review(review), for: .prepareProposal), as: UTF8.self)
        for secret in [setup.readClientID, setup.readSecret, setup.writeClientID, setup.writeSecret] { #expect(!encoded.contains(secret)) }
    }
    @Test func defaultsDenySetupAndWritesEvenWithOtherwiseValidPayload() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch(), c = controller(t, api)
        let d = HelperPolicyDispatcher(controller: c)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .configure, .configure(setup)) }
        #expect(t.mutations == 0 && api.wireWrites == 0)
        let p = provisioner(c, trust: t); try p(setup, {}) // Dummy fixture setup only, outside dispatcher.
        let review = try await prepare(d, epoch)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .approvePolicy, approve(review)) }
        #expect(t.signed.isEmpty && api.wireWrites == 0)
    }
    @Test func writeAdmissionAloneCannotEnableUnguardedProvisioning() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = HelperPolicyDispatcher(controller: controller(t, api), writeAdmission: epoch.admission)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .configure, .configure(setup)) }
        #expect(t.mutations == 0)
    }
    @Test func typedConfigurationIsCreateOnlyAndErrorsNeverEchoSecret() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = try await configured(t, api, epoch)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .configure, .configure(setup)) }
        #expect(t.mutations == 1)
        t.loadError = DispatcherPrivateError()
        guard case .status(.storeUnavailable) = try await call(d, epoch, .status) else { Issue.record("Expected closed unavailable status"); return }
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .example) }
    }
    @Test func crossSessionOrGenerationReuseDisposesDispatcher() async throws {
        for changedGeneration in [false, true] {
            let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
            let d = try await configured(t, api, epoch)
            let id = changedGeneration ? epoch.id : UUID()
            let gen = changedGeneration ? "00000000000000000002" : epoch.generation
            let context = HelperXPCContext(sessionID: id, generation: gen, validate: {})
            let request = HelperXPCRequest(generation: gen, operation: .status)
            await #expect(throws: HelperXPCFailure.staleGeneration) { try await d.handle(request, context: context) }
            await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .status) }
        }
    }
    @Test func requestGenerationMismatchDisposesEvenIfContextIsStillCurrent() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = try await configured(t, api, epoch)
        let wrong = HelperXPCRequest(generation: "00000000000000000002", operation: .status)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await d.handle(wrong, context: epoch.context) }
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .status) }
    }
    @Test func duplicateRequestIDsCannotExerciseAuthorityAgain() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = try await configured(t, api, epoch), id = UUID()
        _ = try await call(d, epoch, .status, id: id)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .status, id: id) }
        #expect(api.reads == 0 && api.wireWrites == 0)
    }
    @Test func disconnectAndAdmissionRevocationDuringOAuthPreventWrite() async throws {
        for revokeAdmission in [false, true] {
            let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
            let d = try await configured(t, api, epoch)
            let review = try await prepare(d, epoch)
            api.onToken = { if revokeAdmission { epoch.admitted = false } else { epoch.active = false; d.connectionInvalidated() } }
            await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .approvePolicy, approve(review)) }
            #expect(api.wireWrites == 0 && t.outcomes.values.first == "rejected" && t.active == nil)
        }
    }
    @Test func guardedProvisionerStopsAfterMidEnrollmentInvalidationAndKeepsPartialMarker() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        var staged = [String]()
        let d = HelperPolicyDispatcher(controller: controller(t, api), writeAdmission: epoch.admission, provision: { _, guardCurrent in
            try guardCurrent(); staged.append("marker")
            // Simulates enrollment returning after the XPC connection ended.
            epoch.active = false
            try guardCurrent(); staged.append("wrapped-key")
            try guardCurrent(); staged.append("configuration")
        })
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .configure, .configure(setup)) }
        #expect(staged == ["marker"])
        #expect(t.mutations == 0)
        epoch.active = true
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(d, epoch, .status) }
    }
    @Test func unknownWriteReconciliationDoesNotRetryOrClearLock() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = try await configured(t, api, epoch)
        let review = try await prepare(d, epoch); api.unknown = true
        await #expect(throws: HelperXPCFailure.unavailable) { try await call(d, epoch, .approvePolicy, approve(review)) }
        guard case .reconciliation(.matchesPrior) = try await call(d, epoch, .reconcile) else { Issue.record("Expected observation without claiming success"); return }
        #expect(api.wireWrites == 1 && t.active != nil)
        await #expect(throws: HelperXPCFailure.rejected) { try await call(d, epoch, .prepareProposal, .proposal(Compiler.example)) }
        #expect(api.wireWrites == 1)
    }
    @Test func malformedAndLookupRequestsFailBeforeControllerReads() async throws {
        let t = DispatcherTrust(), api = DispatcherAPI(), epoch = DispatcherEpoch()
        let d = HelperPolicyDispatcher(controller: controller(t, api))
        for operation in [HelperXPCOperation.configureLookup, .prepareLookup, .approveLookup] {
            await #expect(throws: HelperXPCFailure.rejected) {
                try await d.handle(.init(generation: epoch.generation, operation: operation), context: epoch.context)
            }
        }
        // Empty-body verbs have a zero-byte payload limit; surplus input is
        // rejected as oversized before a body parser or controller is reached.
        await #expect(throws: HelperXPCFailure.oversized) {
            try await d.handle(.init(generation: epoch.generation, operation: .status, payload: Data("unexpected-private-input".utf8)), context: epoch.context)
        }
        #expect(api.reads == 0 && t.mutations == 0)
    }
}
