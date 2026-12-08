import CryptoKit
import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

// Wholly synthetic fixtures. No network, credentials, Secure Enclave or Keychain access.
private enum ControllerFixture {
    static let tailnet = "example.invalid"
    static let node = "nodekey:" + String(repeating: "a", count: 64)
    static let otherNode = "nodekey:" + String(repeating: "b", count: 64)
    static let target = "tag:workload-demo-api"
    static func sha(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    static func device(node: String = node, tags: [String] = [], authorized: Bool = true) -> TailnetDevice {
        TailnetDevice(id: "fixture-device", nodeID: "fixture-node", nodeKey: node, authorized: authorized,
                      tags: tags, name: "fixture.invalid", hostname: "fixture")
    }
}
private enum ControllerFault: Error { case denied, duplicate, missing, disk, interrupted }

@MainActor private final class ControllerTrust: LocalTrust {
    var slots: [String: Data] = [:]
    var reservations: [UUID: Data] = [:]
    var unresolved: UUID?
    var outcomes: [UUID: String] = [:]
    var signed: [Data] = []
    var verified: [Data] = []
    var onSign: (() throws -> Void)?
    var denyVerification = false
    var denyReceipt = false
    var denyFinish = false
    var loadFailure: Error?
    var storeFailure: Error?
    var storeFailureAfterWrite: Error?
    var storeAttempts = 0
    var loadAttempts = 0
    func store(slot: String, value: Data) throws {
        storeAttempts += 1
        if let storeFailure { throw storeFailure }
        if slot == "configuration", slots[slot] != nil { throw MacTrustError.alreadyProvisioned }
        if slot == "receipt", denyReceipt { throw ControllerFault.disk }
        slots[slot] = value
        if let storeFailureAfterWrite { throw storeFailureAfterWrite }
    }
    func load(slot: String) throws -> Data {
        loadAttempts += 1
        if let loadFailure { throw loadFailure }
        guard let result = slots[slot] else { throw MacTrustError.missing }; return result
    }
    func sign(message: Data, reason: String) async throws -> Data {
        signed.append(message); try onSign?(); return message
    }
    func verify(message: Data, signature: Data) throws {
        guard !denyVerification, message == signature else { throw ControllerFault.denied }; verified.append(message)
    }
    func reserveIntent(id: UUID, digest: Data) throws {
        guard unresolved == nil, reservations[id] == nil else { throw ControllerFault.duplicate }
        unresolved = id; reservations[id] = digest
    }
    func finishIntent(id: UUID, outcome: String) throws {
        if denyFinish { throw ControllerFault.disk }
        outcomes[id] = outcome
        if outcome == "applied" || outcome == "rejected" { unresolved = nil }
    }
    func assertNoUnresolvedIntents() throws {
        guard unresolved == nil else { throw ControllerFault.interrupted }
    }
    func unresolvedID() throws -> UUID? { unresolved }
    func unresolvedDigest() throws -> Data? { unresolved.flatMap { reservations[$0] } }
    func hasApplied(id: UUID, digest: Data) throws -> Bool {
        outcomes[id] == "applied" && reservations[id] == digest
    }
}

private final class ControllerAPI: LiveAPI, @unchecked Sendable {
    enum ApplyMode { case success, stale, unknown, wrongBody, unchangedETag }
    var snapshot = PolicySnapshot(bytes: Compiler.fixturePolicy, etag: "\"fixture-1\"")
    var inventory: [TailnetDevice] = []
    var validateFails = false
    var readFails = false
    var policyFailure: Error?
    var inventoryFailure: Error?
    var applyMode = ApplyMode.success
    var policiesRead = 0
    var inventoriesRead = 0
    var validated: [Data] = []
    var submitted: [(Data, String)] = []
    var onApply: (@MainActor () -> Void)?
    var onPolicyRead: (@MainActor () -> Void)?
    var onWriterToken: (@MainActor () -> Void)?
    func getPolicy(using: OAuthCredential) async throws -> PolicySnapshot {
        policiesRead += 1
        if let onPolicyRead { await onPolicyRead() }
        if let policyFailure { throw policyFailure }
        if readFails { throw ControllerFault.interrupted }; return snapshot
    }
    func validate(_ candidate: Data, using: OAuthCredential) async throws {
        validated.append(candidate); if validateFails { throw TailnetAPIError.validationFailed }
    }
    func apply(_ candidate: Data, ifMatch: String, using: OAuthCredential, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> PolicySnapshot {
        if let action = onWriterToken { await action() }
        do { try await beforeDispatch() } catch { throw TailnetAPIError.notDispatched }
        submitted.append((candidate, ifMatch))
        if let onApply { await onApply() }
        switch applyMode {
        case .stale: throw TailnetAPIError.stalePolicy
        case .unknown:
            snapshot = PolicySnapshot(bytes: candidate, etag: "\"fixture-2\"")
            throw TailnetAPIError.outcomeUnknown
        case .wrongBody: return PolicySnapshot(bytes: Compiler.fixturePolicy, etag: "\"fixture-2\"")
        case .unchangedETag: return PolicySnapshot(bytes: candidate, etag: ifMatch)
        case .success:
            guard ifMatch == snapshot.etag else { throw TailnetAPIError.stalePolicy }
            snapshot = PolicySnapshot(bytes: candidate, etag: "\"fixture-2\""); return snapshot
        }
    }
    func devices(using: OAuthCredential) async throws -> [TailnetDevice] {
        inventoriesRead += 1
        if let inventoryFailure { throw inventoryFailure }
        if readFails { throw ControllerFault.interrupted }; return inventory
    }
}

// Scripted transport exercises the real token/GET/parser boundaries. Responses
// and failure strings are wholly synthetic; no URLSession or live store is used.
private actor PrepareFailureWire: HTTPTransport {
    private var results: [Result<HTTPResult, Error>]
    private(set) var requests: [URLRequest] = []
    private(set) var writeCalls = 0
    init(_ results: [Result<HTTPResult, Error>]) { self.results = results }
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        requests.append(request)
        guard !results.isEmpty else { throw ControllerFault.interrupted }
        return try results.removeFirst().get()
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        await attemptedWrite()
        throw ControllerFault.interrupted
    }
    private func attemptedWrite() { writeCalls += 1 }
}

@MainActor struct ControllerTests {
    private let trust = ControllerTrust()
    private let api = ControllerAPI()
    private func controller(clock: @escaping () -> ContinuousClock.Instant = { .now }) -> LiveController {
        LiveController(trust: trust, makeAPI: { target in
            #expect(target == ControllerFixture.tailnet); return api
        }, clock: clock)
    }
    private func legacyConfiguration(node: String? = ControllerFixture.node) throws -> Data {
        var value = ["tailnet": ControllerFixture.tailnet, "vm": "demo-vm", "source": "tag:demo-client",
                     "readID": "fixture-reader", "readSecret": "fixture-reader-material",
                     "writeID": "fixture-writer", "writeSecret": "fixture-writer-material"]
        if let node { value["nodeKey"] = node }
        return try JSONEncoder().encode(value)
    }
    private func configured(clock: @escaping () -> ContinuousClock.Instant = { .now }) throws -> LiveController {
        let c = controller(clock: clock)
        try save(c)
        return c
    }
    private func legacyConfigured() throws -> LiveController {
        trust.slots["configuration"] = try legacyConfiguration()
        return controller()
    }
    private func legacyAppliedReceipt() throws -> (id: UUID, text: String) {
        // Simulate a historical review that actually signed the old pin-bearing
        // bytes. Never retrofit a pin into a new policy-only signed receipt.
        let id = UUID(), text = "Historical signed pinned policy review: " + ControllerFixture.node
        let digest = Data(SHA256.hash(data: Data(text.utf8)))
        trust.reservations[id] = digest
        trust.outcomes[id] = "applied"
        let receipt: [String: Any] = ["id": id.uuidString, "fingerprint": ControllerFixture.sha(Data(text.utf8)),
            "tailnet": ControllerFixture.tailnet, "vm": "demo-vm", "nodeKey": ControllerFixture.node,
            "tag": ControllerFixture.target, "baseETag": "\"fixture-previous\"", "baseHash": ControllerFixture.sha(Data("fixture-prior-policy".utf8)),
            "candidateHash": ControllerFixture.sha(api.snapshot.bytes), "postETag": api.snapshot.etag,
            "appliedAt": Date().timeIntervalSinceReferenceDate]
        trust.slots["receipt"] = try JSONSerialization.data(withJSONObject: receipt)
        return (id, text)
    }
    private func save(_ c: LiveController, fields: [String: String] = [:]) throws {
        try c.configure(tailnet: fields["tailnet"] ?? ControllerFixture.tailnet,
                        vm: fields["vm"] ?? "demo-vm", source: fields["source"] ?? "tag:demo-client",
                        readClientID: fields["readID"] ?? "fixture-reader", readSecret: fields["readSecret"] ?? "fixture-reader-material",
                        writeClientID: fields["writeID"] ?? "fixture-writer", writeSecret: fields["writeSecret"] ?? "fixture-writer-material")
    }
    private var keyProposal: Data {
        Data(String(decoding: Compiler.example, as: UTF8.self).replacingOccurrences(of: "\"browser\"", with: "\"key\"").utf8)
    }
    @Test func invalidLegacyPinCannotClaimConfiguredOrContactTailscale() throws {
        trust.slots["configuration"] = try legacyConfiguration(node: "fixture-invalid-pin")
        let c = controller()
        #expect(throws: SavedSetupReadFailure.validation(LiveFailure.setupNodeKey)) { try c.configured() }
        #expect(trust.storeAttempts == 0)
        #expect(api.policiesRead == 0 && api.inventoriesRead == 0)
        #expect(api.validated.isEmpty && api.submitted.isEmpty && trust.signed.isEmpty)
    }
    @Test func noImplicitRequestsAndConfigureIsCreateOnly() throws {
        let c = try configured()
        #expect(api.policiesRead == 0); #expect(api.inventoriesRead == 0); #expect(trust.signed.isEmpty)
        #expect(throws: LiveFailure.setupAlreadyProvisioned) {
            try c.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                            readClientID: "second-reader", readSecret: "second-reader-material",
                            writeClientID: "second-writer", writeSecret: "second-writer-material")
        }
    }
    @Test func policyOnlySetupRoundTripNeedsNoNodeOrDevice() async throws {
        let c = controller()
        #expect(try c.configured() == false)
        try save(c)
        let stored = try #require(trust.slots["configuration"])
        let configuration = try #require(JSONSerialization.jsonObject(with: stored) as? [String: Any])
        #expect(configuration["nodeKey"] == nil)
        #expect(try c.configured())
        #expect(api.inventory.isEmpty)
        let review = try await c.prepare(proposal: Compiler.example)
        #expect(review.text.contains("no device identity is pinned"))
        #expect(!review.text.contains("nodekey:"))
        #expect(trust.signed.isEmpty && api.submitted.isEmpty)
        let result = try await c.execute(review)
        #expect(result.contains("Policy write confirmed"))
        #expect(result.contains("No device was enrolled or tagged"))
        #expect(api.submitted.count == 1 && trust.signed == [Data(review.text.utf8)])
        let receiptBytes = try #require(trust.slots["receipt"])
        let receipt = try #require(JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any])
        #expect(receipt["nodeKey"] == nil)
        #expect(try await c.reconcile().contains("Current policy matches the candidate"))
        let reads = (api.policiesRead, api.inventoriesRead)
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        #expect(api.policiesRead == reads.0 && api.inventoriesRead == reads.1)
        #expect(trust.slots["configuration"] == stored)
    }
    @Test func setupInputFailuresAreSpecificAndNeverStoreOrUseAPI() throws {
        let failures: [(String, String, LiveFailure)] = [
            ("tailnet", "-", .setupTailnet), ("tailnet", "https://fixture.invalid", .setupTailnet),
            ("vm", "Uppercase", .setupVM), ("vm", "", .setupVM),
            ("source", "fixture", .setupSource), ("source", "tag:Uppercase", .setupSource),
            ("readID", "", .setupReadIDLength), ("readID", String(repeating: "r", count: 257), .setupReadIDLength),
            ("readID", "fixture reader", .setupReadIDCharacters), ("readID", "fixture-reader\n", .setupReadIDCharacters),
            ("readSecret", "", .setupReadSecretLength), ("readSecret", String(repeating: "r", count: 1025), .setupReadSecretLength),
            ("readSecret", "fixture-reader\t", .setupReadSecretCharacters), ("readSecret", "fixture-\u{e9}", .setupReadSecretCharacters),
            ("writeID", "", .setupWriteIDLength), ("writeID", String(repeating: "w", count: 257), .setupWriteIDLength),
            ("writeID", "fixture writer", .setupWriteIDCharacters), ("writeID", "fixture-writer\r", .setupWriteIDCharacters),
            ("writeSecret", "", .setupWriteSecretLength), ("writeSecret", String(repeating: "w", count: 1025), .setupWriteSecretLength),
            ("writeSecret", "fixture-writer\n", .setupWriteSecretCharacters), ("writeSecret", "fixture-\u{e9}", .setupWriteSecretCharacters),
            ("writeID", "fixture-reader", .setupSameIDs), ("writeSecret", "fixture-reader-material", .setupSameSecrets)
        ]
        for (field, value, expected) in failures {
            let c = controller()
            #expect(throws: expected) { try save(c, fields: [field: value]) }
            #expect(!expected.rawValue.contains(value) || value.isEmpty || value == "-")
        }
        #expect(trust.storeAttempts == 0 && trust.loadAttempts == 0 && trust.slots.isEmpty)
        #expect(api.policiesRead == 0 && api.inventoriesRead == 0 && api.validated.isEmpty && api.submitted.isEmpty)
        #expect(trust.signed.isEmpty && trust.reservations.isEmpty)
    }
    @Test func maximumCredentialLengthsRemainAcceptedWithoutPin() throws {
        try save(controller(), fields: ["readID": String(repeating: "r", count: 256), "writeID": String(repeating: "w", count: 256),
                                        "readSecret": String(repeating: "r", count: 1024), "writeSecret": String(repeating: "w", count: 1024)])
        #expect(trust.storeAttempts == 1)
        #expect(api.policiesRead == 0 && api.submitted.isEmpty)
    }
    @Test func duplicateSignalsRequireVerifiedReadbackBeforeClaimingExistingSetup() throws {
        for signal in [MacTrustError.alreadyProvisioned, .replay] {
            for saved in [nil, Data("fixture-corrupt-record".utf8), try legacyConfiguration(), try legacyConfiguration(node: nil)] {
                trust.slots = saved.map { ["configuration": $0] } ?? [:]
                trust.storeFailure = signal
                let expected: LiveFailure = saved == nil || saved == Data("fixture-corrupt-record".utf8)
                    ? .setupSaveUnconfirmed : .setupAlreadyProvisioned
                #expect(throws: expected) { try save(controller()) }
                #expect(trust.slots["configuration"] == saved)
            }
        }
        #expect(trust.storeAttempts == 8 && trust.loadAttempts == 8)
        #expect(api.policiesRead == 0 && api.inventoriesRead == 0 && api.submitted.isEmpty && trust.signed.isEmpty)
    }
    @Test func storageFailureAfterPersistenceIsUnconfirmedNotAbsentOrPreviouslySaved() throws {
        trust.storeFailureAfterWrite = MacTrustError.unavailable
        #expect(throws: LiveFailure.setupSaveUnconfirmed) { try save(controller()) }
        #expect(trust.slots["configuration"] != nil)
        #expect(trust.storeAttempts == 1 && trust.loadAttempts == 0)
        #expect(api.policiesRead == 0 && api.submitted.isEmpty && trust.signed.isEmpty)
    }
    @Test func savedSetupFailureIdentifiesDecodeVersusLocalValidationWithoutExtraReads() throws {
        let c = controller()
        trust.slots["configuration"] = Data("fixture-corrupt-record".utf8)
        do { _ = try c.configured(); Issue.record("Malformed setup unexpectedly accepted") }
        catch { #expect(error.localizedDescription.contains("encoding")) }
        trust.slots["configuration"] = try legacyConfiguration(node: "fixture-invalid-pin")
        do { _ = try c.configured(); Issue.record("Invalid setup unexpectedly accepted") }
        catch { #expect(error.localizedDescription.contains("local validation")) }
        #expect(trust.loadAttempts == 2 && trust.storeAttempts == 0)
        #expect(api.policiesRead == 0 && api.inventoriesRead == 0 && api.validated.isEmpty && api.submitted.isEmpty)
        #expect(trust.signed.isEmpty && trust.verified.isEmpty && trust.reservations.isEmpty)
    }

    @Test func savedFieldValidationReportsOnlyFixedFieldCategory() throws {
        let original = try JSONSerialization.jsonObject(with: legacyConfiguration(node: nil)) as! [String: Any]
        let variants: [(String, String, LiveFailure)] = [
            ("vm", "private-invalid-label!", .setupVM),
            ("source", "private-invalid-source", .setupSource),
            ("tailnet", "https://private-invalid.invalid", .setupTailnet),
            ("readID", "private invalid reader", .setupReadIDCharacters),
            ("readSecret", "private invalid reader material", .setupReadSecretCharacters),
            ("writeID", "private invalid writer", .setupWriteIDCharacters),
            ("writeSecret", "private invalid writer material", .setupWriteSecretCharacters)
        ]
        for (field, value, failure) in variants {
            var object = original; object[field] = value
            trust.slots["configuration"] = try JSONSerialization.data(withJSONObject: object)
            do { _ = try controller().configured(); Issue.record("Invalid saved field unexpectedly accepted") }
            catch {
                #expect(error as? SavedSetupReadFailure == .validation(failure))
                #expect(!error.localizedDescription.contains(value))
                #expect(!String(reflecting: error).contains(value))
            }
        }
        #expect(trust.loadAttempts == variants.count && trust.storeAttempts == 0)
        #expect(api.policiesRead == 0 && api.inventoriesRead == 0 && api.validated.isEmpty && api.submitted.isEmpty)
        #expect(trust.signed.isEmpty && trust.reservations.isEmpty)
    }

    @Test func unreadableOrMalformedSavedSetupNeverClaimsAbsentOrComplete() throws {
        let c = controller()
        trust.loadFailure = MacTrustError.missing
        #expect(try c.configured() == false)
        for (failure, expected): (MacTrustError, SavedSetupReadFailure) in [
            (.unavailable, .store(nil)), (.keyChanged, .authority),
            (.unresolvedIntent, .authority), (.replay, .unconfirmed)
        ] {
            trust.loadFailure = failure
            #expect(throws: expected) { try c.configured() }
        }
        trust.loadFailure = nil
        trust.slots["configuration"] = Data("fixture-corrupt-record".utf8)
        #expect(throws: SavedSetupReadFailure.encoding) { try c.configured() }
        trust.slots["configuration"] = try legacyConfiguration(node: nil)
        #expect(try c.configured())
        trust.storeFailure = MacTrustError.alreadyProvisioned
        trust.loadFailure = MacTrustError.unavailable
        #expect(throws: LiveFailure.setupSaveUnconfirmed) { try save(c) }
        #expect(trust.storeAttempts == 1 && api.policiesRead == 0 && api.submitted.isEmpty)
    }
    @Test func legacyPinnedSetupAndHistoricalReceiptRemainBoundWithoutRewrite() async throws {
        let c = try legacyConfigured(), original = try #require(trust.slots["configuration"])
        _ = try legacyAppliedReceipt()
        #expect(try c.configured())
        #expect(trust.storeAttempts == 0)
        #expect(try await c.reconcile().contains("Current policy matches the candidate"))
        api.inventory = [ControllerFixture.device(tags: [ControllerFixture.target])]
        #expect(try await c.checkEnrollment().contains("authorized pinned node"))
        #expect(trust.slots["configuration"] == original)
        let receipt = try #require(trust.slots["receipt"])
        var object = try #require(JSONSerialization.jsonObject(with: receipt) as? [String: Any])
        let reads = (api.policiesRead, api.inventoriesRead)
        object.removeValue(forKey: "nodeKey")
        trust.slots["receipt"] = try JSONSerialization.data(withJSONObject: object)
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        object["nodeKey"] = ControllerFixture.otherNode
        trust.slots["receipt"] = try JSONSerialization.data(withJSONObject: object)
        await #expect(throws: LiveFailure.noReceipt) { try await c.checkEnrollment() }
        trust.slots["receipt"] = receipt
        trust.slots["configuration"] = try legacyConfiguration(node: nil)
        await #expect(throws: LiveFailure.noReceipt) { try await c.checkEnrollment() }
        #expect(api.policiesRead == reads.0 && api.inventoriesRead == reads.1)
    }
    @Test func newPolicyReviewFromLegacySetupDoesNotReuseItsPin() async throws {
        let c = try legacyConfigured(), original = try #require(trust.slots["configuration"])
        let review = try await c.prepare(proposal: Compiler.example)
        #expect(!review.text.contains(ControllerFixture.node) && !review.text.contains("nodekey:"))
        #expect(review.text.contains("Proposal label:"))
        _ = try await c.execute(review)
        let receipt = try #require(trust.slots["receipt"])
        let object = try #require(JSONSerialization.jsonObject(with: receipt) as? [String: Any])
        #expect(object["nodeKey"] == nil && object["version"] as? Int == 2)
        #expect(try await c.reconcile().contains("Current policy matches the candidate"))
        let reads = (api.policiesRead, api.inventoriesRead)
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        #expect(api.policiesRead == reads.0 && api.inventoriesRead == reads.1)
        #expect(trust.slots["configuration"] == original)
    }
    @Test func setupErrorsNeverEchoPrivateUnderlyingFailures() throws {
        struct PrivateFailure: Error, CustomStringConvertible {
            var description: String { "fixture-private-error-not-for-status" }
        }
        trust.storeFailure = PrivateFailure()
        do { try save(controller()); Issue.record("Store unexpectedly succeeded") }
        catch {
            #expect(error as? LiveFailure == .setupSaveUnconfirmed)
            #expect(!error.localizedDescription.contains("fixture-private-error-not-for-status"))
            #expect(!error.localizedDescription.contains("fixture-reader-material"))
        }
        trust.loadFailure = PrivateFailure()
        do { _ = try controller().configured(); Issue.record("Read unexpectedly succeeded") }
        catch {
            #expect(error as? SavedSetupReadFailure == .unconfirmed)
            #expect(!error.localizedDescription.contains("fixture-private-error-not-for-status"))
            #expect(!String(reflecting: error).contains("fixture-private-error-not-for-status"))
        }
        #expect(api.policiesRead == 0 && api.submitted.isEmpty)
    }
    @Test func exactDisplayedReviewIsSignedAndOnlyReviewedBodyPostedOnce() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        let candidate = try #require(api.validated.last)
        #expect(review.text.hasSuffix(String(decoding: candidate, as: UTF8.self)))
        #expect(review.fingerprint == ControllerFixture.sha(Data(review.text.utf8)))
        #expect(!review.text.contains("nodekey:")); #expect(review.text.contains("If-Match: \"fixture-1\""))
        #expect(api.submitted.isEmpty); #expect(trust.signed.isEmpty)
        let result = try await c.execute(review)
        #expect(result.contains("No key was issued")); #expect(trust.signed == [Data(review.text.utf8)])
        #expect(trust.verified == trust.signed); #expect(api.submitted.count == 1)
        #expect(api.submitted.first?.0 == candidate); #expect(api.submitted.first?.1 == "\"fixture-1\"")
        #expect(trust.reservations[review.id] == Data(SHA256.hash(data: Data(review.text.utf8))))
        #expect(trust.outcomes[review.id] == "applied"); #expect(trust.unresolved == nil)
        #expect(api.policiesRead == 3)
        let receiptBytes = try #require(trust.slots["receipt"])
        let receipt = try #require(JSONSerialization.jsonObject(with: receiptBytes) as? [String: Any])
        #expect(receipt["postETag"] as? String == "\"fixture-2\"")
        #expect(receipt["readbackETag"] as? String == receipt["postETag"] as? String)
        #expect(receipt["postAcknowledgedAt"] != nil && receipt["appliedAt"] != nil)
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
        #expect(api.submitted.count == 1)
    }
    @Test func serverValidationFailureNeverSignsOrPosts() async throws {
        let c = try configured(); api.validateFails = true
        await #expect(throws: LiveFailure.validation) { try await c.prepare(proposal: Compiler.example) }
        #expect(api.validated.count == 1); #expect(trust.signed.isEmpty); #expect(api.submitted.isEmpty)
    }
    @Test func keyProposalFailsClosedBeforeValidationOrApproval() async throws {
        let c = try configured()
        await #expect(throws: LiveFailure.keyDisabled) { try await c.prepare(proposal: keyProposal) }
        #expect(api.validated.isEmpty); #expect(trust.signed.isEmpty); #expect(api.submitted.isEmpty)
        #expect(api.policiesRead == 0); #expect(api.inventoriesRead == 0)
    }
    @Test func stalePolicyBeforePOSTConsumesApprovalWithoutWriting() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        api.snapshot = PolicySnapshot(bytes: Compiler.fixturePolicy, etag: "\"fixture-new\"")
        await #expect(throws: LiveFailure.stale) { try await c.execute(review) }
        #expect(api.submitted.isEmpty); #expect(trust.reservations.isEmpty)
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
    }
    @Test func sameETagWithChangedPolicyBytesStillRejects() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        api.snapshot = PolicySnapshot(bytes: Compiler.fixturePolicy + Data(" ".utf8), etag: "\"fixture-1\"")
        await #expect(throws: LiveFailure.stale) { try await c.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func stalePolicyOnPOSTIsRejectedWithoutRetry() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example); api.applyMode = .stale
        await #expect(throws: LiveFailure.stale) { try await c.execute(review) }
        #expect(api.submitted.count == 1); #expect(trust.outcomes[review.id] == "rejected"); #expect(trust.unresolved == nil)
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }; #expect(api.submitted.count == 1)
    }
    @Test func changedInventoryOccupyingNewTagBlocksWriteAfterTap() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        trust.onSign = { api.inventory = [ControllerFixture.device(node: ControllerFixture.otherNode, tags: [ControllerFixture.target])] }
        await #expect(throws: LiveFailure.stale) { try await c.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func expiryBeforeTapDoesNotSignAndExpiryDuringTapDoesNotPost() async throws {
        var t = ContinuousClock.now; let c = try configured(clock: { t })
        let first = try await c.prepare(proposal: Compiler.example); t = t.advanced(by: .seconds(120))
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(first) }; #expect(trust.signed.isEmpty)
        let second = try await c.prepare(proposal: Compiler.example)
        trust.onSign = { t = t.advanced(by: .seconds(120)) }
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(second) }; #expect(api.submitted.isEmpty)
    }
    @Test func cancellationDuringBiometricsDoesNotPostAndCannotReplay() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        trust.onSign = { throw ControllerFault.denied }
        await #expect(throws: LiveFailure.signature) { try await c.execute(review) }
        trust.onSign = nil
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func discardDuringBiometricsInvalidatesPlan() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        trust.onSign = { c.discard() }
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func signatureVerificationFailureBlocksWrite() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example); trust.denyVerification = true
        await #expect(throws: LiveFailure.signature) { try await c.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func reviewReplacementAndInvalidReplacementPreventOldApproval() async throws {
        let c = try configured(), first = try await c.prepare(proposal: Compiler.example)
        let second = try await c.prepare(proposal: Compiler.example)
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(first) }
        await #expect(throws: LiveFailure.invalid) { try await c.prepare(proposal: Data()) }
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(second) }; #expect(api.submitted.isEmpty)
    }
    @Test func reviewCannotCrossControllerEvenWithSameConfiguration() async throws {
        let c = try configured(), other = controller(), review = try await c.prepare(proposal: Compiler.example)
        await #expect(throws: LiveFailure.obsolete) { try await other.execute(review) }; #expect(api.submitted.isEmpty)
    }
    @Test func unknownOutcomeBlocksSecondControllerAndReadOnlyReconciliationDoesNotUnlock() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example); api.applyMode = .unknown
        await #expect(throws: LiveFailure.unknown) { try await c.execute(review) }
        #expect(trust.unresolved == review.id); #expect(trust.outcomes[review.id] == "unknown")
        let restarted = controller()
        await #expect(throws: LiveFailure.blocked) { try await restarted.prepare(proposal: Compiler.example) }
        let before = api.submitted.count, result = try await restarted.reconcile()
        #expect(result.contains("matches the candidate")); #expect(result.contains("still blocks writes"))
        #expect(api.submitted.count == before); #expect(trust.unresolved == review.id)
        await #expect(throws: LiveFailure.blocked) { try await restarted.checkEnrollment() }
    }
    @Test func crashAfterReservationBeforePOSTBlocksRestart() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example); trust.denyReceipt = true
        await #expect(throws: LiveFailure.blocked) { try await c.execute(review) }
        #expect(trust.unresolved == review.id); #expect(api.submitted.isEmpty)
        let restarted = controller()
        await #expect(throws: LiveFailure.blocked) { try await restarted.prepare(proposal: Compiler.example) }
        await #expect(throws: LiveFailure.noReceipt) { try await restarted.reconcile() }; #expect(api.submitted.isEmpty)
    }
    @Test func anotherControllerReservationBlocksPreviouslyPreparedApproval() async throws {
        let c = try configured(), first = try await c.prepare(proposal: Compiler.example), second = controller()
        let other = try await second.prepare(proposal: Compiler.example)
        try trust.reserveIntent(id: first.id, digest: Data(repeating: 0, count: 32))
        await #expect(throws: LiveFailure.blocked) { try await second.execute(other) }; #expect(api.submitted.isEmpty)
    }
    @Test func malformedSuccessNeverClearsDurableLock() async throws {
        for mode in [ControllerAPI.ApplyMode.wrongBody, .unchangedETag] {
            let localTrust = ControllerTrust(), localAPI = ControllerAPI()
            let c = LiveController(trust: localTrust, makeAPI: { _ in localAPI }, clock: { .now })
            try c.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                            readClientID: "fixture-reader", readSecret: "fixture-reader-material", writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
            let review = try await c.prepare(proposal: Compiler.example); localAPI.applyMode = mode
            await #expect(throws: LiveFailure.unknown) { try await c.execute(review) }
            #expect(localTrust.unresolved == review.id); #expect(localAPI.submitted.count == 1)
        }
    }
    @Test func acknowledgedPOSTIsNotConfirmationWhenIndependentReaderGETFails() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        api.onApply = { api.policyFailure = TailnetAPIError.credentialRejected }
        await #expect(throws: LiveFailure.unknown) { try await c.execute(review) }
        #expect(api.policiesRead == 3)
        #expect(api.submitted.count == 1)
        #expect(trust.outcomes[review.id] == "unknown")
        #expect(trust.unresolved == review.id)
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
        await #expect(throws: LiveFailure.blocked) { try await controller().prepare(proposal: Compiler.example) }
        #expect(api.submitted.count == 1)
    }
    private enum PostDispatchFailure: CaseIterable {
        case revokedBeforeRead, revokedDuringRead, expiredBeforeRead, expiredDuringRead
        case changedConfigurationBeforeRead, changedConfigurationDuringRead
        case acknowledgementStore, confirmationStore
    }
    @Test func postDispatchInvalidationAndStoreFailuresLeaveTheIntentUnresolved() async throws {
        for failure in PostDispatchFailure.allCases {
            let localTrust = ControllerTrust(), localAPI = ControllerAPI()
            var now = ContinuousClock.now, connected = true
            let c = LiveController(trust: localTrust, makeAPI: { _ in localAPI }, clock: { now })
            try c.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                            readClientID: "fixture-reader", readSecret: "fixture-reader-material",
                            writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
            let review = try await c.prepare(proposal: Compiler.example)
            localAPI.onApply = {
                switch failure {
                case .revokedBeforeRead: connected = false
                case .expiredBeforeRead: now = now.advanced(by: .seconds(121))
                case .changedConfigurationBeforeRead: localTrust.slots["configuration"] = Data("replaced".utf8)
                case .acknowledgementStore: localTrust.denyReceipt = true
                default: break
                }
            }
            localAPI.onPolicyRead = {
                guard localAPI.policiesRead == 3 else { return }
                switch failure {
                case .revokedDuringRead: connected = false
                case .expiredDuringRead: now = now.advanced(by: .seconds(121))
                case .changedConfigurationDuringRead: localTrust.slots["configuration"] = Data("replaced".utf8)
                case .confirmationStore: localTrust.denyReceipt = true
                default: break
                }
            }
            await #expect(throws: LiveFailure.unknown) {
                try await c.execute(review, sessionValidity: { if !connected { throw ControllerFault.denied } })
            }
            let didRead: Bool
            switch failure {
            case .revokedDuringRead, .expiredDuringRead, .changedConfigurationDuringRead, .confirmationStore: didRead = true
            default: didRead = false
            }
            #expect(localAPI.policiesRead == (didRead ? 3 : 2))
            #expect(localAPI.submitted.count == 1)
            #expect(localTrust.unresolved == review.id)
            #expect(localTrust.outcomes[review.id] == "unknown")
            let bytes = try #require(localTrust.slots["receipt"])
            let receipt = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            #expect(receipt["appliedAt"] == nil)
            #expect(receipt["readbackETag"] == nil)
            #expect((receipt["postAcknowledgedAt"] != nil) == didRead)
            let restart = LiveController(trust: localTrust, makeAPI: { _ in localAPI }, clock: { .now })
            await #expect(throws: LiveFailure.blocked) { try await restart.prepare(proposal: Compiler.example) }
            await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
            #expect(localAPI.submitted.count == 1)
        }
    }
    @Test func journalFinishFailureIsUnknownWithoutRetry() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example); trust.denyFinish = true
        await #expect(throws: LiveFailure.unknown) { try await c.execute(review) }
        #expect(trust.unresolved == review.id); #expect(api.submitted.count == 1)
        await #expect(throws: LiveFailure.blocked) { try await controller().prepare(proposal: Compiler.example) }
    }
    @Test func reconciliationAndPinnedEnrollmentAreReadOnly() async throws {
        let c = try legacyConfigured()
        _ = try legacyAppliedReceipt()
        let writes = api.submitted.count, signatures = trust.signed.count
        #expect(try await c.reconcile().contains("matches the candidate"))
        #expect(try await c.checkEnrollment().contains("Waiting"))
        api.inventory = [ControllerFixture.device(node: ControllerFixture.otherNode)]
        #expect(try await c.checkEnrollment().contains("Waiting"))
        api.inventory = [ControllerFixture.device(node: ControllerFixture.otherNode, tags: [ControllerFixture.target])]
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        api.inventory = [ControllerFixture.device(tags: [ControllerFixture.target], authorized: false)]
        #expect(try await c.checkEnrollment().contains("waiting"))
        api.inventory = [ControllerFixture.device(tags: [ControllerFixture.target, "tag:extra"])]
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        api.inventory = [ControllerFixture.device(tags: [ControllerFixture.target])]
        #expect(try await c.checkEnrollment().contains("authorized pinned node"))
        #expect(api.submitted.count == writes); #expect(trust.signed.count == signatures)
        api.snapshot = PolicySnapshot(bytes: api.snapshot.bytes, etag: "\"external-change\"")
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        #expect(api.submitted.count == writes)
    }
    @Test func matchingPinnedNodeCannotHideASecondDestinationTagHolder() async throws {
        let c = try legacyConfigured()
        _ = try legacyAppliedReceipt()
        let writes = api.submitted.count, signatures = trust.signed.count
        let pinned = ControllerFixture.device(tags: [ControllerFixture.target])
        let conflict = TailnetDevice(id: "fixture-other-device", nodeID: "fixture-other-node", nodeKey: ControllerFixture.otherNode,
            authorized: false, tags: [ControllerFixture.target], name: "other.invalid", hostname: "other")
        for inventory in [[pinned, conflict], [conflict, pinned]] {
            api.inventory = inventory
            await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        }
        #expect(api.submitted.count == writes); #expect(trust.signed.count == signatures)
    }
    @Test func approvalExpiryDuringWriterTokenAcquisitionNeverDispatchesPOST() async throws {
        var t = ContinuousClock.now
        let c = try configured(clock: { t }), review = try await c.prepare(proposal: Compiler.example)
        api.onWriterToken = { t = t.advanced(by: .seconds(120)) }
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
        #expect(api.submitted.isEmpty); #expect(trust.unresolved == nil)
        #expect(trust.outcomes[review.id] == "rejected")
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
        #expect(api.submitted.isEmpty)
    }
    @Test func discardDuringWriterTokenAcquisitionNeverDispatchesPOST() async throws {
        let c = try configured(), review = try await c.prepare(proposal: Compiler.example)
        api.onWriterToken = { c.discard() }
        await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
        #expect(api.submitted.isEmpty); #expect(trust.unresolved == nil)
        #expect(trust.outcomes[review.id] == "rejected")
    }
    @Test func oldSuccessfulReceiptCannotDescribeANewerCrashedIntent() async throws {
        let c = try configured(), first = try await c.prepare(proposal: Compiler.example)
        _ = try await c.execute(first)
        let secondProposal = Data(String(decoding: Compiler.example, as: UTF8.self)
            .replacingOccurrences(of: ControllerFixture.target, with: "tag:workload-second").utf8)
        let second = try await c.prepare(proposal: secondProposal)
        trust.denyReceipt = true
        await #expect(throws: LiveFailure.blocked) { try await c.execute(second) }
        #expect(trust.unresolved == second.id); #expect(api.submitted.count == 1)
        let restarted = controller(), beforeReads = api.policiesRead
        await #expect(throws: LiveFailure.noReceipt) { try await restarted.reconcile() }
        #expect(api.policiesRead == beforeReads); #expect(api.submitted.count == 1)
        #expect(trust.unresolved == second.id)
    }
    @Test func credentialLengthsMatchTransportBoundsBeforeConfigurationIsStored() throws {
        for longID in [true, false] {
            let localTrust = ControllerTrust(), localAPI = ControllerAPI()
            let c = LiveController(trust: localTrust, makeAPI: { _ in localAPI }, clock: { .now })
            #expect(throws: longID ? LiveFailure.setupReadIDLength : LiveFailure.setupReadSecretLength) {
                try c.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                    readClientID: longID ? String(repeating: "r", count: 257) : "fixture-reader",
                    readSecret: longID ? "fixture-reader-material" : String(repeating: "r", count: 4097),
                    writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
            }
            #expect(localTrust.slots["configuration"] == nil); #expect(localAPI.policiesRead == 0)
        }
    }
    @Test func enrollmentCannotUseMutableReceiptWithoutMatchingAppliedJournalRecord() async throws {
        let c = try legacyConfigured(), review = try legacyAppliedReceipt()
        api.inventory = [ControllerFixture.device(tags: [ControllerFixture.target])]
        #expect(try await c.checkEnrollment().contains("authorized pinned node"))
        let before = api.policiesRead
        trust.reservations[review.id] = Data(repeating: 0, count: 32)
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        #expect(api.policiesRead == before); #expect(api.submitted.isEmpty)
        trust.reservations[review.id] = Data(SHA256.hash(data: Data(review.text.utf8)))
        trust.outcomes[review.id] = "rejected"
        await #expect(throws: LiveFailure.enrollment) { try await c.checkEnrollment() }
        #expect(api.policiesRead == before); #expect(api.submitted.isEmpty)
    }
    @Test func prepareReaderPhaseFailuresNeverValidateSignReserveOrWrite() async throws {
        let marker = "synthetic-private-reader-error-must-not-escape"
        func response(_ body: Data, status: Int = 200, headers: [String: String] = [:]) -> Result<HTTPResult, Error> {
            .success(.init(status: status, headers: headers, body: body))
        }
        let token = response(Data(#"{"access_token":"fake-reader-token","token_type":"Bearer","expires_in":3600}"#.utf8))
        let policy = response(Compiler.fixturePolicy, headers: ["etag": "\"reader-fixture\"", "content-type": "application/hujson"])
        for resource in [LiveReadFailure.Resource.policy, .inventory] {
            for phase in [LiveReadFailure.Phase.oauth, .get, .response] {
                var failures: [(Result<HTTPResult, Error>, LiveReadFailure.Cause)] = []
                if phase == .response {
                    failures.append((response(Data(marker.utf8)), .invalidResponse))
                } else {
                    failures.append((.failure(NSError(domain: marker, code: 7821, userInfo: [NSLocalizedDescriptionKey: marker])), .unavailable))
                    for status in [401, 403, 404, 429, 500, 599] {
                        failures.append((response(Data(marker.utf8), status: status), .http(.init(rawValue: status))))
                    }
                    if phase == .oauth { failures.append((response(Data(marker.utf8)), .invalidResponse)) }
                }
                for (failure, cause) in failures {
                    var results: [Result<HTTPResult, Error>] = resource == .inventory ? [token, policy] : []
                    if phase != .oauth { results.append(token) }
                    results.append(failure)
                    let wire = PrepareFailureWire(results), localTrust = ControllerTrust()
                    let controller = LiveController(trust: localTrust, makeAPI: { try TailnetAPI(tailnet: $0, transport: wire) }, clock: { .now })
                    try controller.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                                             readClientID: "synthetic-reader", readSecret: "synthetic-reader-secret",
                                             writeClientID: "synthetic-writer", writeSecret: "synthetic-writer-secret")
                    let expected = LiveReadFailure(resource: resource, phase: phase, cause: cause)
                    do {
                        _ = try await controller.prepare(proposal: Compiler.example)
                        Issue.record("Expected a reader failure before candidate validation")
                    } catch {
                        #expect(error as? LiveReadFailure == expected)
                        for text in [error.localizedDescription, String(describing: error), String(reflecting: error)] {
                            for forbidden in [marker, ControllerFixture.tailnet, "fake-reader-token", "synthetic-reader-secret", "599"] {
                                #expect(!text.contains(forbidden))
                            }
                        }
                    }
                    let requests = await wire.requests
                    #expect(requests.count == results.count)
                    #expect(!requests.contains { $0.url?.path.hasSuffix("/acl/validate") == true })
                    #expect(!requests.contains { $0.httpMethod == "POST" && $0.url?.path.hasSuffix("/acl") == true })
                    #expect(await wire.writeCalls == 0)
                    #expect(localTrust.signed.isEmpty); #expect(localTrust.verified.isEmpty)
                    #expect(localTrust.reservations.isEmpty); #expect(localTrust.slots["receipt"] == nil)
                    #expect(localTrust.storeAttempts == 1) // Only the explicit fake setup.
                }
            }
        }
    }

    @Test func unclassifiedReaderErrorsNeverGuessOAuthOrAcceptWrongResource() async throws {
        for resource in [LiveReadFailure.Resource.policy, .inventory] {
            let wrongResource: LiveReadFailure.Resource = resource == .policy ? .inventory : .policy
            for error: Error in [ControllerFault.interrupted, TailnetAPIError.credentialRejected,
                                 LiveReadFailure(resource: wrongResource, phase: .oauth, cause: .http(.forbidden))] {
                let localTrust = ControllerTrust(), localAPI = ControllerAPI()
                if resource == .policy { localAPI.policyFailure = error } else { localAPI.inventoryFailure = error }
                let c = LiveController(trust: localTrust, makeAPI: { _ in localAPI }, clock: { .now })
                try c.configure(tailnet: ControllerFixture.tailnet, vm: "demo-vm", source: "tag:demo-client",
                                readClientID: "synthetic-reader", readSecret: "synthetic-reader-secret",
                                writeClientID: "synthetic-writer", writeSecret: "synthetic-writer-secret")
                await #expect(throws: LiveReadFailure(resource: resource, phase: .unconfirmed, cause: .unconfirmed)) {
                    try await c.prepare(proposal: Compiler.example)
                }
                #expect(localAPI.policiesRead == 1)
                #expect(localAPI.inventoriesRead == (resource == .policy ? 0 : 1))
                #expect(localAPI.validated.isEmpty); #expect(localAPI.submitted.isEmpty)
                #expect(localTrust.signed.isEmpty); #expect(localTrust.reservations.isEmpty)
            }
        }
    }

    @Test func readFailureAndMissingReceiptsNeverProduceWrites() async throws {
        let c = try configured(); api.readFails = true
        await #expect(throws: LiveReadFailure(resource: .policy, phase: .unconfirmed, cause: .unconfirmed)) { try await c.prepare(proposal: Compiler.example) }
        api.readFails = false
        await #expect(throws: LiveFailure.noReceipt) { try await c.reconcile() }
        await #expect(throws: LiveFailure.noReceipt) { try await c.checkEnrollment() }
        #expect(api.submitted.isEmpty); #expect(trust.signed.isEmpty)
    }
}
