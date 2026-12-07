import CryptoKit
import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

/// Pure synthetic payload tests. No authority, LocalInstall, view, XPC connection,
/// network, signing key or Keychain is constructed or exercised here.
struct HelperOperationPayloadTests {
    private let setup = HelperSetupPayload(tailnet: "example.invalid", proposalLabel: "example-plan", sourceTag: "tag:example-client",
                                           readClientID: "fixture-reader", readSecret: "fixture-reader-material",
                                           writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
    private func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }
    private func object(_ bytes: Data, change: (inout [String: Any]) -> Void) throws -> Data {
        var value = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        change(&value)
        return try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    private func review(bytes: Data = Data("Exact synthetic review\n".utf8), version: Int = 1, fingerprint: String? = nil) throws -> HelperPolicyReview {
        let hash = fingerprint ?? SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        let fields: [String: Any] = ["version": version, "handle": UUID().uuidString, "reviewBytes": bytes.base64EncodedString(), "fingerprint": hash]
        return try JSONDecoder().decode(HelperPolicyReview.self, from: JSONSerialization.data(withJSONObject: fields))
    }

    @Test func sevenFieldSetupRoundTripsWithoutPinOrOverwriteAuthority() throws {
        let bytes = try HelperOperationPayloadCodec.encodeInput(.configure(setup), for: .configure)
        let decoded = try HelperOperationPayloadCodec.decodeInput(bytes, for: .configure)
        guard case .configure(let fields) = decoded else { Issue.record("Expected typed setup"); return }
        #expect(fields == setup)
        let keys = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        #expect(Set(keys.keys) == ["tailnet", "proposalLabel", "sourceTag", "readClientID", "readSecret", "writeClientID", "writeSecret"])
        #expect(try HelperOperationPayloadCodec.encodeOutput(.none, for: .configure) == Data())
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeOutput(bytes, for: .configure) }
    }

    @Test func setupRejectsEachInvalidFieldAndAmbiguousJSON() throws {
        let good = try encode(setup)
        for (key, invalid): (String, Any) in [
            ("tailnet", "https://example.invalid"), ("tailnet", "-"), ("proposalLabel", "has spaces"),
            ("sourceTag", "*"), ("readClientID", ""), ("writeClientID", "has space"),
            ("readSecret", "line\nbreak"), ("writeSecret", "é"),
            ("readClientID", String(repeating: "a", count: 257)), ("writeClientID", setup.readClientID),
            ("writeSecret", setup.readSecret), ("readSecret", String(repeating: "a", count: 1025))] {
            let bad = try object(good) { $0[key] = invalid }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(bad, for: .configure) }
        }
        for extra in ["nodeKey", "overwrite", "url", "signature", "generation"] {
            let bad = try object(good) { $0[extra] = "unexpected" }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(bad, for: .configure) }
        }
        let duplicate = Data(("{\"tailnet\":\"example.invalid\"," + String(decoding: good, as: UTF8.self).dropFirst()).utf8)
        let escaped = Data(String(decoding: good, as: UTF8.self).replacingOccurrences(of: "\"tailnet\"", with: "\"tailn\\u0065t\"").utf8)
        let missing = try object(good) { $0.removeValue(forKey: "readSecret") }
        for bad in [duplicate, escaped, missing, good + Data([10]), Data("null".utf8), Data("{broken".utf8)] {
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(bad, for: .configure) }
        }
    }

    @Test func emptyOperationsHaveNoArgumentsOrCredentialReply() throws {
        for op: HelperXPCOperation in [.status, .checkPolicyRead, .example, .discard, .reconcile, .close] {
            #expect(try HelperOperationPayloadCodec.encodeInput(.none, for: op).isEmpty)
            guard case .none = try HelperOperationPayloadCodec.decodeInput(Data(), for: op) else { Issue.record("Unexpected input"); return }
            #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeInput(Data("{}".utf8), for: op) }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeInput(.configure(setup), for: op) }
        }
        for op: HelperXPCOperation in [.configure, .discard, .close] {
            guard case .none = try HelperOperationPayloadCodec.decodeOutput(Data(), for: op) else { Issue.record("Expected empty ack"); return }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeOutput(.example(Compiler.example), for: op) }
        }
    }

    @Test func proposalsAndHandoffsAreBoundedStrictDomainInputs() throws {
        let bytes = try HelperOperationPayloadCodec.encodeInput(.proposal(Compiler.example), for: .prepareProposal)
        guard case .proposal(let decoded) = try HelperOperationPayloadCodec.decodeInput(bytes, for: .prepareProposal) else { Issue.record("Expected proposal"); return }
        #expect(decoded == Compiler.example)
        let handoff = Data("TAILGATE/1\nSynthetic proposal\n\n".utf8) + Compiler.example
        let frame = try HelperOperationPayloadCodec.encodeInput(.handoff(handoff), for: .prepareHandoff)
        guard case .handoff(let same) = try HelperOperationPayloadCodec.decodeInput(frame, for: .prepareHandoff) else { Issue.record("Expected handoff"); return }
        #expect(same == handoff)
        for bad in [Data(), Data("{\"version\":1,\"version\":1}".utf8), Data("{\"value\":true,}".utf8), Data("{\"url\":\"https://example.invalid\"".utf8)] {
            #expect(throws: (any Error).self) { try HelperOperationPayloadCodec.encodeInput(.proposal(bad), for: .prepareProposal) }
        }
        for (key, value) in [("url", "https://example.invalid"), ("mode", "key"), ("sign", "arbitrary")] {
            let bad = try object(Compiler.example) { $0[key] = value }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeInput(.proposal(bad), for: .prepareProposal) }
            let badHandoff = Data("TAILGATE/1\nSynthetic proposal\n\n".utf8) + bad
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeInput(.handoff(badHandoff), for: .prepareHandoff) }
        }
        #expect(throws: HelperXPCFailure.oversized) {
            try HelperOperationPayloadCodec.encodeInput(.proposal(Data(repeating: 32, count: 16_385)), for: .prepareProposal)
        }
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(bytes, for: .prepareHandoff) }
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(Data("{\"proposal\":\"not base64\"}".utf8), for: .prepareProposal) }
    }

    @Test func approvalCarriesOnlyHandleAndDisplayedDigest() throws {
        let approval = HelperPolicyApproval(handle: UUID(), displayedFingerprint: String(repeating: "a", count: 64))
        let bytes = try HelperOperationPayloadCodec.encodeInput(.approval(approval), for: .approvePolicy)
        guard case .approval(let decoded) = try HelperOperationPayloadCodec.decodeInput(bytes, for: .approvePolicy) else { Issue.record("Expected approval"); return }
        #expect(decoded == approval)
        let fields = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
        #expect(Set(fields.keys) == ["handle", "displayedFingerprint"])
        for bad in ["", String(repeating: "A", count: 64), String(repeating: "g", count: 64), String(repeating: "a", count: 63)] {
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeInput(.approval(.init(handle: UUID(), displayedFingerprint: bad)), for: .approvePolicy) }
        }
        for key in ["reviewBytes", "policy", "signature", "url", "approved"] {
            let bad = try object(bytes) { $0[key] = "unexpected" }
            #expect(throws: (any Error).self) { try HelperOperationPayloadCodec.decodeInput(bad, for: .approvePolicy) }
        }
        let malformed = try object(bytes) { $0["handle"] = "not-a-uuid" }
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(malformed, for: .approvePolicy) }
    }

    @Test func reviewBytesAndDigestMustMatchButNeverBecomeApproval() throws {
        let value = try review()
        for op: HelperXPCOperation in [.prepareProposal, .prepareHandoff] {
            let bytes = try HelperOperationPayloadCodec.encodeOutput(.review(value), for: op)
            guard case .review(let decoded) = try HelperOperationPayloadCodec.decodeOutput(bytes, for: op) else { Issue.record("Expected review"); return }
            #expect(value == decoded)
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeInput(bytes, for: op) }
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeOutput(try object(bytes) { $0["secret"] = "unexpected" }, for: op) }
        }
        for invalid in [try review(version: 2), try review(bytes: Data()), try review(bytes: Data([0xff])),
                        try review(bytes: Data([0])), try review(fingerprint: String(repeating: "a", count: 64)),
                        try review(bytes: Data(repeating: 97, count: HelperOperationPayloadCodec.maximumReviewBytes + 1))] {
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeOutput(.review(invalid), for: .prepareProposal) }
        }
    }

    @Test func successfulRepliesUseOnlyClosedStatusVocabulary() throws {
        for status: HelperSetupStatus in [.notConfigured, .configured, .legacyBlocked, .storeUnavailable, .integrityUnverified, .invalidConfiguration, .partialConfiguration] {
            let bytes = try HelperOperationPayloadCodec.encodeOutput(.status(status), for: .status)
            guard case .status(let decoded) = try HelperOperationPayloadCodec.decodeOutput(bytes, for: .status) else { Issue.record("Expected status"); return }
            #expect(decoded == status)
        }
        for bad in [Data("{\"status\":\"arbitrary-secret\"}".utf8), Data("{\"status\":\"configured\",\"token\":\"unexpected\"}".utf8)] {
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeOutput(bad, for: .status) }
        }
        let written = try HelperOperationPayloadCodec.encodeOutput(.policyWrite(.policyApplied), for: .approvePolicy)
        guard case .policyWrite(.policyApplied) = try HelperOperationPayloadCodec.decodeOutput(written, for: .approvePolicy) else { Issue.record("Expected policy outcome"); return }
        for observation: HelperPolicyObservation in [.matchesCandidate, .matchesPrior, .matchesNeither] {
            let bytes = try HelperOperationPayloadCodec.encodeOutput(.reconciliation(observation), for: .reconcile)
            guard case .reconciliation(let decoded) = try HelperOperationPayloadCodec.decodeOutput(bytes, for: .reconcile) else { Issue.record("Expected observation"); return }
            #expect(decoded == observation)
        }
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeOutput(Data("{\"outcome\":\"enrolled\"}".utf8), for: .approvePolicy) }
        #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.encodeOutput(.policyWrite(.policyApplied), for: .reconcile) }
    }

    @Test func lookupVerbsAreUnsupportedAndCannotReturnInventoryOrSecrets() {
        for op: HelperXPCOperation in [.configureLookup, .prepareLookup, .approveLookup] {
            #expect(!HelperOperationPayloadCodec.supports(op))
            #expect(throws: HelperXPCFailure.rejected) { try HelperOperationPayloadCodec.decodeInput(Data(), for: op) }
            #expect(throws: HelperXPCFailure.rejected) { try HelperOperationPayloadCodec.encodeInput(.none, for: op) }
            #expect(throws: HelperXPCFailure.rejected) { try HelperOperationPayloadCodec.decodeOutput(Data("{}".utf8), for: op) }
            #expect(throws: HelperXPCFailure.rejected) { try HelperOperationPayloadCodec.encodeOutput(.none, for: op) }
        }
    }

    @Test func boundsAreEnforcedBeforeJSONParsing() {
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeInput(Data(repeating: 123, count: 8193), for: .configure) }
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeInput(Data(repeating: 123, count: 193), for: .approvePolicy) }
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeInput(Data(repeating: 123, count: HelperXPCCodec.maximumRequestPayload + 1), for: .prepareProposal) }
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeOutput(Data(repeating: 123, count: 1025), for: .status) }
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeOutput(Data(repeating: 123, count: 24_001), for: .example) }
        #expect(throws: HelperXPCFailure.oversized) { try HelperOperationPayloadCodec.decodeOutput(Data(repeating: 123, count: 180_001), for: .prepareProposal) }
    }

    @Test func debugAndErrorsNeverEchoProvisioningValues() throws {
        let value = HelperOperationInput.configure(setup)
        for string in [String(describing: setup), String(reflecting: setup), String(describing: value), String(reflecting: value), String(describing: Mirror(reflecting: setup)), String(describing: Mirror(reflecting: value))] {
            for secret in [setup.tailnet, setup.readClientID, setup.readSecret, setup.writeClientID, setup.writeSecret] { #expect(!string.contains(secret)) }
        }
        do {
            _ = try HelperOperationPayloadCodec.decodeInput(Data("{\"unexpected\":\"fixture-private-value\"}".utf8), for: .configure)
            Issue.record("Malformed setup unexpectedly accepted")
        } catch {
            #expect(error as? HelperXPCFailure == .invalidMessage)
            #expect(!String(describing: error).contains("fixture-private-value"))
        }
    }
}
