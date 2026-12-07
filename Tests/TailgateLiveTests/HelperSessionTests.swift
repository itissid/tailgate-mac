import CryptoKit
import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

// Synthetic-only controller fixtures; no NSXPC, Keychain, Touch ID or real HTTP.
private enum HelperFixtureError: Error { case missing, duplicate, expired }
@MainActor private final class HelperTrust: LocalTrust {
    var values: [String: Data] = [:]
    var signed: [Data] = []
    var reserved: [UUID: Data] = [:]
    var outcomes: [UUID: String] = [:]
    var active: UUID?
    var onSign: (() -> Void)?
    func store(slot: String, value: Data) throws {
        if slot == "configuration", values[slot] != nil { throw HelperFixtureError.duplicate }
        values[slot] = value
    }
    func load(slot: String) throws -> Data {
        guard let value = values[slot] else { throw MacTrustError.missing }; return value
    }
    func sign(message: Data, reason: String) async throws -> Data { signed.append(message); onSign?(); return message }
    func verify(message: Data, signature: Data) throws { #expect(message == signature) }
    func reserveIntent(id: UUID, digest: Data) throws { reserved[id] = digest; active = id }
    func finishIntent(id: UUID, outcome: String) throws {
        outcomes[id] = outcome
        if outcome != "unknown" { active = nil }
    }
    func assertNoUnresolvedIntents() throws { if active != nil { throw MacTrustError.unresolvedIntent } }
    func unresolvedID() throws -> UUID? { active }
    func unresolvedDigest() throws -> Data? { active.flatMap { reserved[$0] } }
    func hasApplied(id: UUID, digest: Data) throws -> Bool { outcomes[id] == "applied" && reserved[id] == digest }
}
@MainActor private final class HelperAPI: LiveAPI {
    var snapshot = PolicySnapshot(bytes: Compiler.fixturePolicy, etag: "\"helper-before\"")
    var reads = 0, inventories = 0, validations = 0, writeAttempts = 0, policyWrites = 0
    var onWriterToken: (() -> Void)?
    var onPolicyRead: (() -> Void)?
    var onInventory: (() -> Void)?
    var onValidation: (() -> Void)?
    var unknownWrite = false
    func getPolicy(using: OAuthCredential) async throws -> PolicySnapshot { reads += 1; onPolicyRead?(); return snapshot }
    func devices(using: OAuthCredential) async throws -> [TailnetDevice] { inventories += 1; onInventory?(); return [] }
    func validate(_ candidate: Data, using: OAuthCredential) async throws { validations += 1; onValidation?() }
    func apply(_ candidate: Data, ifMatch: String, using: OAuthCredential, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> PolicySnapshot {
        writeAttempts += 1
        onWriterToken?()
        do { try beforeDispatch() } catch { throw TailnetAPIError.notDispatched }
        policyWrites += 1
        if unknownWrite { throw TailnetAPIError.outcomeUnknown }
        #expect(ifMatch == snapshot.etag)
        snapshot = PolicySnapshot(bytes: candidate, etag: "\"helper-after\"")
        return snapshot
    }
}
@MainActor private final class HelperEpoch {
    var value = UUID()
    var now = ContinuousClock.now
    func check(_ expected: UUID) throws { if value != expected { throw HelperFixtureError.expired } }
}
// Uses the real TailnetAPI OAuth/parser/dispatch path, substituting only the
// wire. An epoch change is delivered during writer-token acquisition, not at an
// earlier approval preflight. No URLSession or real network is constructed.
private actor HelperWire: HTTPTransport {
    private(set) var writerTokens = 0, dispatchedPolicyWrites = 0
    private let rotate: @MainActor () -> Void
    init(rotate: @escaping @MainActor () -> Void) { self.rotate = rotate }
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        let path = request.url?.path ?? ""
        if path.hasSuffix("/oauth/token") {
            let writer = String(data: request.httpBody ?? Data(), encoding: .utf8)?.contains("client_id=synthetic-writer") == true
            if writer { writerTokens += 1; await rotate() }
            return HTTPResult(status: 200, headers: [:], body: Data(#"{"access_token":"fixture-token","token_type":"Bearer","expires_in":3600}"#.utf8))
        }
        if path.hasSuffix("/devices") {
            return HTTPResult(status: 200, headers: [:], body: Data(#"{"devices":[]}"#.utf8))
        }
        if path.hasSuffix("/acl/validate") { return HTTPResult(status: 200, headers: [:], body: Data("{}".utf8)) }
        guard path.hasSuffix("/acl"), request.httpMethod == "GET" else { throw HelperFixtureError.missing }
        return HTTPResult(status: 200, headers: ["content-type": "application/hujson", "etag": "\"helper-before\""], body: Compiler.fixturePolicy)
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        do { try beforeDispatch() } catch { throw TailnetAPIError.notDispatched }
        await recordWrite()
        throw TailnetAPIError.outcomeUnknown
    }
    private func recordWrite() { dispatchedPolicyWrites += 1 }
}

@MainActor struct HelperSessionTests {
    private func configured(_ trust: HelperTrust, _ api: HelperAPI, clock: @escaping () -> ContinuousClock.Instant = { .now }) throws -> LiveController {
        let controller = LiveController(trust: trust, makeAPI: { _ in api }, clock: clock)
        try controller.configure(tailnet: "helper.invalid", vm: "demo-vm", source: "tag:demo-client",
                                 readClientID: "synthetic-reader", readSecret: "synthetic-reader-material",
                                 writeClientID: "synthetic-writer", writeSecret: "synthetic-writer-material")
        return controller
    }
    private func session(_ trust: HelperTrust, _ api: HelperAPI, _ epoch: HelperEpoch) throws -> HelperPolicySession {
        let expected = epoch.value
        let controller = try configured(trust, api, clock: { epoch.now })
        return HelperPolicySession(controller: controller, validateSession: { try epoch.check(expected) }, clock: { epoch.now })
    }
    private func approval(_ review: HelperPolicyReview) -> HelperPolicyApproval {
        HelperPolicyApproval(handle: review.handle, displayedFingerprint: review.fingerprint)
    }
    @Test func exactDisplayBytesAreSignedOnceAndRepliesContainNoCredentialsOrAuthority() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let review = try await session.prepare(.json(Compiler.example))
        #expect(review.version == 1)
        #expect(review.fingerprint == SHA256.hash(data: review.reviewBytes).map { String(format: "%02x", $0) }.joined())
        let decoded = try JSONDecoder().decode(HelperPolicyReview.self, from: JSONEncoder().encode(review))
        #expect(decoded == review)
        let result = try await session.approve(approval(review))
        #expect(result.contains("Policy write confirmed"))
        #expect(trust.signed == [review.reviewBytes])
        #expect(api.policyWrites == 1 && trust.active == nil)
        #expect(trust.outcomes.values.first == "applied")
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        #expect(api.policyWrites == 1)
        let output = String(decoding: try JSONEncoder().encode(review), as: UTF8.self) + result
        for secret in ["synthetic-reader", "synthetic-reader-material", "synthetic-writer", "synthetic-writer-material"] {
            #expect(!output.contains(secret))
        }
        let keys = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(review)) as? [String: Any])
        #expect(Set(keys.keys) == Set(["version", "handle", "reviewBytes", "fingerprint"]))
    }
    @Test func alteredDisplayDigestConsumesHandleAndNeverSignsOrWrites() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let review = try await session.prepare(.json(Compiler.example))
        let altered = SHA256.hash(data: review.reviewBytes + Data(" changed".utf8)).map { String(format: "%02x", $0) }.joined()
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(.init(handle: review.handle, displayedFingerprint: altered)) }
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        #expect(trust.signed.isEmpty && trust.reserved.isEmpty && api.policyWrites == 0)
    }
    @Test func handlesAreOpaquePerSessionAndCannotCrossControllers() async throws {
        let t1 = HelperTrust(), t2 = HelperTrust(), a1 = HelperAPI(), a2 = HelperAPI(), e1 = HelperEpoch(), e2 = HelperEpoch()
        let first = try session(t1, a1, e1), second = try session(t2, a2, e2)
        let r1 = try await first.prepare(.json(Compiler.example)), r2 = try await second.prepare(.json(Compiler.example))
        #expect(r1.handle != r2.handle)
        await #expect(throws: LiveFailure.obsolete) { try await second.approve(approval(r1)) }
        await #expect(throws: LiveFailure.obsolete) { try await second.approve(approval(r2)) }
        #expect(t2.signed.isEmpty && a2.policyWrites == 0)
        _ = try await first.approve(approval(r1))
        #expect(a1.policyWrites == 1)
    }
    @Test func discardAndReplacementInvalidatePreviousHandle() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let first = try await session.prepare(.json(Compiler.example))
        session.discard()
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(first)) }
        let second = try await session.prepare(.json(Compiler.example))
        let third = try await session.prepare(.json(Compiler.example))
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(second)) }
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(third)) }
        #expect(trust.signed.isEmpty && api.policyWrites == 0)
    }
    @Test func deadlineAndEpochExpireWithoutAnySigning() async throws {
        for rotate in [false, true] {
            let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
            let session = try session(trust, api, epoch)
            let review = try await session.prepare(.json(Compiler.example))
            if rotate { epoch.value = UUID() } else { epoch.now = epoch.now.advanced(by: .seconds(121)) }
            await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
            #expect(trust.signed.isEmpty && api.policyWrites == 0)
        }
    }
    @Test func disconnectAtAnyPrepareAwaitNeverReturnsAUsableReview() async throws {
        for stage in 0...2 {
            let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
            let session = try session(trust, api, epoch)
            if stage == 0 { api.onPolicyRead = { session.close() } }
            if stage == 1 { api.onInventory = { session.close() } }
            if stage == 2 { api.onValidation = { session.close() } }
            await #expect(throws: LiveFailure.obsolete) { try await session.prepare(.json(Compiler.example)) }
            #expect(api.inventories == (stage == 0 ? 0 : 1))
            #expect(api.validations == (stage == 2 ? 1 : 0))
            #expect(trust.signed.isEmpty && api.policyWrites == 0)
            #expect(throws: LiveFailure.obsolete) { try session.configured() }
        }
    }
    @Test func disconnectWhileTouchIDIsPendingStopsBeforeFreshReadsOrReservation() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let review = try await session.prepare(.json(Compiler.example))
        trust.onSign = { session.close() }
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        #expect(trust.signed.count == 1 && trust.reserved.isEmpty)
        #expect(api.reads == 1 && api.policyWrites == 0)
    }
    @Test func disconnectDuringFinalFreshReadStopsBeforeInventoryOrReservation() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let review = try await session.prepare(.json(Compiler.example))
        api.onPolicyRead = { session.close() }
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        #expect(api.reads == 2 && api.inventories == 1)
        #expect(trust.reserved.isEmpty && api.policyWrites == 0)
    }
    @Test func realOAuthAcquisitionEpochChangeReachesDispatchGuardButNeverPolicyWire() async throws {
        let trust = HelperTrust(), epoch = HelperEpoch()
        let expected = epoch.value
        let wire = HelperWire(rotate: { epoch.value = UUID() })
        let controller = LiveController(trust: trust, makeAPI: { try TailnetAPI(tailnet: $0, transport: wire) }, clock: { epoch.now })
        try controller.configure(tailnet: "helper.invalid", vm: "demo-vm", source: "tag:demo-client",
                                 readClientID: "synthetic-reader", readSecret: "synthetic-reader-material",
                                 writeClientID: "synthetic-writer", writeSecret: "synthetic-writer-material")
        let session = HelperPolicySession(controller: controller, validateSession: { try epoch.check(expected) }, clock: { epoch.now })
        let review = try await session.prepare(.json(Compiler.example))
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        #expect(await wire.writerTokens == 1)
        #expect(await wire.dispatchedPolicyWrites == 0)
        #expect(trust.outcomes.values.first == "rejected" && trust.active == nil)
    }
    @Test func unknownOutcomeIsRetainedAndReconciliationNeverRetriesIt() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        let review = try await session.prepare(.json(Compiler.example))
        api.unknownWrite = true
        await #expect(throws: LiveFailure.unknown) { try await session.approve(approval(review)) }
        #expect(api.policyWrites == 1 && trust.active != nil)
        await #expect(throws: LiveFailure.obsolete) { try await session.approve(approval(review)) }
        let status = try await session.reconcile()
        #expect(status.contains("unresolved journal entry still blocks writes"))
        #expect(api.writeAttempts == 1 && api.policyWrites == 1 && trust.active != nil)
        await #expect(throws: LiveFailure.blocked) { try await session.prepare(.json(Compiler.example)) }
    }
    @Test func invalidSessionNeverReturnsConfigurationOrExampleAndDoesNotEchoCheckError() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let session = try session(trust, api, epoch)
        epoch.value = UUID()
        #expect(throws: LiveFailure.obsolete) { try session.configured() }
        #expect(throws: LiveFailure.obsolete) { try session.exampleProposal() }
        await #expect(throws: LiveFailure.obsolete) { try await session.prepare(.json(Compiler.example)) }
        await #expect(throws: LiveFailure.obsolete) { try await session.reconcile() }
        #expect(api.reads == 0 && api.inventories == 0 && api.policyWrites == 0)
    }
    @Test func controllerChecksInstallerEpochAfterWriterTokenBeforeAnyWrite() async throws {
        let trust = HelperTrust(), api = HelperAPI(), epoch = HelperEpoch()
        let controller = try configured(trust, api)
        let expected = epoch.value
        let review = try await controller.prepare(proposal: Compiler.example)
        api.onWriterToken = { epoch.value = UUID() }
        await #expect(throws: LiveFailure.obsolete) {
            try await controller.execute(review, sessionValidity: { try epoch.check(expected) })
        }
        #expect(api.writeAttempts == 1)
        #expect(api.policyWrites == 0)
        #expect(trust.outcomes[review.id] == "rejected")
        #expect(trust.active == nil)
    }
}
