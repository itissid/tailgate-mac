import CryptoKit
import Foundation
import TailgateCore

/// Write-only provisioning input. This value is never a successful reply. Validation
/// checks local shape, not OAuth authority or permission to replace existing setup.
/// The helper must still call the existing create-only controller operation.
public struct HelperSetupPayload: Codable, Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public let tailnet, proposalLabel, sourceTag: String
    public let readClientID, readSecret, writeClientID, writeSecret: String

    public init(tailnet: String, proposalLabel: String, sourceTag: String,
                readClientID: String, readSecret: String, writeClientID: String, writeSecret: String) {
        self.tailnet = tailnet; self.proposalLabel = proposalLabel; self.sourceTag = sourceTag
        self.readClientID = readClientID; self.readSecret = readSecret
        self.writeClientID = writeClientID; self.writeSecret = writeSecret
    }
    public var description: String { "Tailgate setup input [redacted]" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["input": "<redacted>"]) }

    /// Pure shared field validation for the signed setup form. Throws only fixed
    /// LiveFailure validation cases; performs no store, network or key operation.
    public func validateFields() throws {
        try PolicySetupValidation.validate(tailnet: tailnet, vm: proposalLabel, source: sourceTag,
            readID: readClientID, readSecret: readSecret, writeID: writeClientID, writeSecret: writeSecret)
    }
    fileprivate func validate() throws {
        do { try validateFields() } catch { throw HelperXPCFailure.invalidMessage }
    }
}

/// Fixed input alternatives, never generic JSON dictionaries or a URL/sign/read API.
/// Lookup verbs intentionally have no input case until their disclosure session is
/// integrated: they fail closed instead of creating a raw inventory return path.
public enum HelperOperationInput: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    case none
    case configure(HelperSetupPayload)
    case proposal(Data)
    case handoff(Data)
    case approval(HelperPolicyApproval)
    public var description: String { "Tailgate operation input [redacted]" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["input": "<redacted>"]) }
}

/// Local diagnosis only: no existence oracle for individual slots, raw store error,
/// account names or underlying error details can be returned.
public enum HelperSetupStatus: String, Codable, Sendable {
    case notConfigured, configured, legacyBlocked, storeUnavailable, integrityUnverified, invalidConfiguration, partialConfiguration
}

/// Successful writes do not establish device enrollment or packet reachability.
public enum HelperPolicyWriteOutcome: String, Codable, Sendable {
    case policyApplied
}

/// Observation only; a match cannot clear an unknown write or authorize a retry.
public enum HelperPolicyObservation: String, Codable, Sendable {
    case matchesCandidate, matchesPrior, matchesNeither
}

/// There is deliberately no String/Data catch-all and no provisioning-input reply.
/// Only human review and example bytes may cross back, in their operation-specific
/// schemas; all status/action results are fixed vocabulary or an empty ack.
public enum HelperOperationOutput: Sendable, CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    case none
    case status(HelperSetupStatus)
    case statusFailure(HelperReaderFailure)
    case setup(HelperReaderSetupOutcome)
    case policyRead(HelperPolicyReadOutcome)
    case example(Data)
    case review(HelperPolicyReview)
    case policyWrite(HelperPolicyWriteOutcome)
    case reconciliation(HelperPolicyObservation)
    public var description: String { "Tailgate operation output [redacted]" }
    public var debugDescription: String { description }
    public var customMirror: Mirror { Mirror(self, children: ["output": "<redacted>"]) }
}

/// Inner per-verb codec, composed with HelperXPCCodec's bounded authenticated
/// envelope. Canonical re-encoding rejects duplicate, unknown, escaped-alias and
/// noncanonical keys before dispatch. Values containing passwords are never
/// included in error payloads or debug descriptions. No method exercises authority.
public enum HelperOperationPayloadCodec {
    public static let maximumSetupBytes = 8192
    public static let maximumProposalBytes = 16_384
    public static let maximumReviewBytes = 131_072
    private static let maximumApprovalBytes = 192

    private struct Proposal: Codable { let proposal: Data }
    private struct Handoff: Codable { let handoff: Data }
    private struct Status: Codable { let status: HelperSetupStatus }
    private struct SetupResult: Codable { let setup: HelperReaderSetupOutcome }
    private struct ReadResult: Codable { let policyRead: HelperPolicyReadOutcome }
    private struct StatusFailure: Codable { let failure: HelperReaderFailure }
    private struct WriteResult: Codable { let outcome: HelperPolicyWriteOutcome }
    private struct Observation: Codable { let observation: HelperPolicyObservation }

    public static func supports(_ operation: HelperXPCOperation) -> Bool {
        switch operation {
        case .configureLookup, .prepareLookup, .approveLookup: return false
        default: return true
        }
    }

    public static func encodeInput(_ input: HelperOperationInput, for operation: HelperXPCOperation) throws -> Data {
        try supported(operation)
        let bytes: Data
        switch (operation, input) {
        case (.status, .none), (.checkPolicyRead, .none), (.example, .none), (.discard, .none), (.reconcile, .none), (.close, .none):
            bytes = Data()
        case (.configure, .configure(let setup)):
            try setup.validate(); bytes = try encode(setup)
        case (.prepareProposal, .proposal(let proposal)):
            try validateProposal(proposal); bytes = try encode(Proposal(proposal: proposal))
        case (.prepareHandoff, .handoff(let handoff)):
            try validateHandoff(handoff); bytes = try encode(Handoff(handoff: handoff))
        case (.approvePolicy, .approval(let approval)):
            try validateApproval(approval); bytes = try encode(approval)
        default: throw HelperXPCFailure.invalidMessage
        }
        try inputSize(bytes, operation)
        return bytes
    }

    public static func decodeInput(_ bytes: Data, for operation: HelperXPCOperation) throws -> HelperOperationInput {
        try supported(operation); try inputSize(bytes, operation)
        switch operation {
        case .status, .checkPolicyRead, .example, .discard, .reconcile, .close:
            guard bytes.isEmpty else { throw HelperXPCFailure.invalidMessage }; return .none
        case .configure:
            let setup: HelperSetupPayload = try decode(bytes)
            try setup.validate(); return .configure(setup)
        case .prepareProposal:
            let value: Proposal = try decode(bytes)
            try validateProposal(value.proposal); return .proposal(value.proposal)
        case .prepareHandoff:
            let value: Handoff = try decode(bytes)
            try validateHandoff(value.handoff); return .handoff(value.handoff)
        case .approvePolicy:
            let value: HelperPolicyApproval = try decode(bytes)
            try validateApproval(value); return .approval(value)
        case .configureLookup, .prepareLookup, .approveLookup:
            throw HelperXPCFailure.rejected
        }
    }

    public static func encodeOutput(_ output: HelperOperationOutput, for operation: HelperXPCOperation) throws -> Data {
        try supported(operation)
        let bytes: Data
        switch (operation, output) {
        case (.configure, .none), (.discard, .none), (.close, .none): bytes = Data()
        case (.status, .status(let value)): bytes = try encode(Status(status: value))
        case (.status, .statusFailure(let value)): bytes = try encode(StatusFailure(failure: value))
        case (.configure, .setup(let value)): bytes = try encode(SetupResult(setup: value))
        case (.checkPolicyRead, .policyRead(let value)): bytes = try encode(ReadResult(policyRead: value))
        case (.example, .example(let proposal)):
            try validateProposal(proposal); bytes = try encode(Proposal(proposal: proposal))
        case (.prepareProposal, .review(let review)), (.prepareHandoff, .review(let review)):
            try validateReview(review); bytes = try encode(review)
        case (.approvePolicy, .policyWrite(let result)): bytes = try encode(WriteResult(outcome: result))
        case (.reconcile, .reconciliation(let result)): bytes = try encode(Observation(observation: result))
        default: throw HelperXPCFailure.invalidMessage
        }
        try outputSize(bytes, operation)
        return bytes
    }

    public static func decodeOutput(_ bytes: Data, for operation: HelperXPCOperation) throws -> HelperOperationOutput {
        try supported(operation)
        try outputSize(bytes, operation)
        let output: HelperOperationOutput
        switch operation {
        case .discard, .close:
            guard bytes.isEmpty else { throw HelperXPCFailure.invalidMessage }; output = .none
        case .configure:
            output = bytes.isEmpty ? .none : .setup(try decode(bytes, as: SetupResult.self).setup)
        case .checkPolicyRead: output = .policyRead(try decode(bytes, as: ReadResult.self).policyRead)
        case .status:
            if let value = try? decode(bytes, as: Status.self) { output = .status(value.status) }
            else { output = .statusFailure(try decode(bytes, as: StatusFailure.self).failure) }
        case .example:
            let value: Proposal = try decode(bytes); try validateProposal(value.proposal); output = .example(value.proposal)
        case .prepareProposal, .prepareHandoff:
            let value: HelperPolicyReview = try decode(bytes); try validateReview(value); output = .review(value)
        case .approvePolicy: output = .policyWrite(try decode(bytes, as: WriteResult.self).outcome)
        case .reconcile: output = .reconciliation(try decode(bytes, as: Observation.self).observation)
        case .configureLookup, .prepareLookup, .approveLookup: throw HelperXPCFailure.rejected
        }
        return output
    }

    /// Same canonical setup schema, but preserves the bounded local validation
    /// reason for the authenticated reader-only runtime (never arbitrary errors).
    static func decodeReaderSetup(_ bytes: Data) throws -> HelperSetupPayload {
        try inputSize(bytes, .configure)
        let setup: HelperSetupPayload = try decode(bytes)
        try setup.validateFields()
        return setup
    }

    private static func supported(_ operation: HelperXPCOperation) throws {
        guard supports(operation) else { throw HelperXPCFailure.rejected }
    }
    private static func inputSize(_ bytes: Data, _ operation: HelperXPCOperation) throws {
        let limit: Int
        switch operation {
        case .configure: limit = maximumSetupBytes
        case .approvePolicy: limit = maximumApprovalBytes
        case .prepareProposal, .prepareHandoff: limit = HelperXPCCodec.maximumRequestPayload
        default: limit = 0
        }
        guard bytes.count <= limit else { throw HelperXPCFailure.oversized }
    }
    private static func outputSize(_ bytes: Data, _ operation: HelperXPCOperation) throws {
        let limit: Int
        switch operation {
        case .status, .configure, .checkPolicyRead: limit = 1024
        case .approvePolicy, .reconcile: limit = 128
        case .example: limit = 24_000
        case .prepareProposal, .prepareHandoff: limit = 180_000
        default: limit = 0
        }
        guard bytes.count <= limit else { throw HelperXPCFailure.oversized }
    }
    private static func validateApproval(_ value: HelperPolicyApproval) throws {
        guard digest(value.displayedFingerprint) else { throw HelperXPCFailure.invalidMessage }
    }
    private static func validateReview(_ review: HelperPolicyReview) throws {
        guard review.version == 1, (1...maximumReviewBytes).contains(review.reviewBytes.count),
              String(data: review.reviewBytes, encoding: .utf8) != nil,
              !review.reviewBytes.contains(0), digest(review.fingerprint),
              SHA256.hash(data: review.reviewBytes).map({ String(format: "%02x", $0) }).joined() == review.fingerprint else {
            throw HelperXPCFailure.invalidMessage
        }
    }
    private static func digest(_ text: String) -> Bool {
        text.utf8.count == 64 && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
    private static func validateHandoff(_ bytes: Data) throws {
        guard (1...AgentHandoff.maximumBytes).contains(bytes.count) else { throw HelperXPCFailure.oversized }
        do { try validateProposal(AgentHandoff.decode(bytes).proposal) } catch { throw HelperXPCFailure.invalidMessage }
    }
    private static func validateProposal(_ bytes: Data) throws {
        guard (1...maximumProposalBytes).contains(bytes.count) else { throw HelperXPCFailure.oversized }
        // First establish strict ASCII/duplicate-key/depth/node-count bounds. Then
        // validate the closed proposal grammar using selectors from that same
        // untrusted proposal. This is only shape, never a trusted binding: the
        // controller must recheck against its own saved setup before any request.
        do {
            _ = try AgentHandoff.decode(Data("TAILGATE/1\nLocal proposal\n\n".utf8) + bytes)
            guard let root = try JSONSerialization.jsonObject(with: bytes) as? [String: Any],
                  let label = root["vm"] as? String, let grants = root["grants"] as? [[String: Any]],
                  let source = grants.first?["src"] as? String,
                  try Compiler.preflightLive(proposal: bytes, vm: label, source: source) == "browser" else {
                throw HelperXPCFailure.invalidMessage
            }
        } catch { throw HelperXPCFailure.invalidMessage }
    }
    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        do { return try encoder.encode(value) } catch { throw HelperXPCFailure.invalidMessage }
    }
    private static func decode<T: Codable>(_ bytes: Data, as: T.Type = T.self) throws -> T {
        guard !bytes.isEmpty else { throw HelperXPCFailure.invalidMessage }
        do {
            let value = try JSONDecoder().decode(T.self, from: bytes)
            guard try encode(value) == bytes else { throw HelperXPCFailure.invalidMessage }
            return value
        } catch { throw HelperXPCFailure.invalidMessage }
    }
}
