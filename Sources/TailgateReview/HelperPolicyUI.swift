import CryptoKit
import Foundation
import TailgateLive

/// The displayed review is immutable UTF-8. A digest is always recomputed from
/// exactly the text rendered by LiveWorkbench, not accepted from an editable UI.
struct PolicyUIReview {
    let id: UUID
    let text: String
    let fingerprint: String
    init(id: UUID, bytes: Data, fingerprint: String) throws {
        guard let text = String(data: bytes, encoding: .utf8), Data(text.utf8) == bytes,
              !bytes.isEmpty, bytes.count <= HelperOperationPayloadCodec.maximumReviewBytes,
              !bytes.contains(0), Self.digest(text) == fingerprint else { throw HelperXPCFailure.invalidMessage }
        self.id = id; self.text = text; self.fingerprint = fingerprint
    }
    static func digest(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }
}

@MainActor protocol PolicyUIBackend: AnyObject {
    func configured() async throws -> Bool
    func configure(_ setup: HelperSetupPayload) async throws
    func exampleProposal() async throws -> Data
    func prepare(proposal: Data, handoff: Data?) async throws -> PolicyUIReview
    func approve(_ review: PolicyUIReview) async throws -> String
    func reconcile() async throws -> String
    /// Synchronous local invalidation must revoke the remote review even while a
    /// previous XPC call is suspended. It must not issue a policy retry.
    func discard()
    func close()
}

@MainActor protocol PolicyUITransport: AnyObject {
    func send(_ operation: HelperXPCOperation, payload: Data) async throws -> Data
    func close()
}
extension HelperXPCClient: PolicyUITransport {}

@MainActor enum PolicyUIBackendFactory {
    static let localIdentifier = "dev.tailgate.local-review"
    static func open(bundleIdentifier: String? = Bundle.main.bundleIdentifier,
                     helper: (@MainActor () throws -> any PolicyUIBackend)? = nil,
                     production: (@MainActor () throws -> any PolicyUIBackend)? = nil) throws -> any PolicyUIBackend {
        // Never fall through when a helper pin, service, or generation is absent.
        if bundleIdentifier == localIdentifier {
            if let helper { return try helper() }
            return HelperPolicyUIBackend()
        }
        if let production { return try production() }
        return try DirectPolicyUIBackend()
    }
}

/// Local-review UI: no LocalTrust, Keychain access, API client or fallback.
@MainActor final class HelperPolicyUIBackend: PolicyUIBackend {
    private let transport: any PolicyUITransport
    init(transport: any PolicyUITransport) { self.transport = transport }
    convenience init() {
        self.init(transport: HelperXPCClient(source: HelperInstallSnapshot.source(for: .ui)))
    }
    private func call(_ operation: HelperXPCOperation, _ input: HelperOperationInput = .none) async throws -> HelperOperationOutput {
        let bytes = try HelperOperationPayloadCodec.encodeInput(input, for: operation)
        do {
            let reply = try await transport.send(operation, payload: bytes)
            return try HelperOperationPayloadCodec.decodeOutput(reply, for: operation)
        } catch {
            transport.close()
            throw (error as? HelperXPCFailure) ?? HelperXPCFailure.unavailable
        }
    }
    func configured() async throws -> Bool {
        guard case .status(let status) = try await call(.status) else { throw HelperXPCFailure.invalidMessage }
        switch status {
        case .configured: return true
        case .notConfigured: return false
        case .legacyBlocked, .integrityUnverified, .storeUnavailable, .invalidConfiguration:
            throw PolicyUIStatusFailure(status: status)
        }
    }
    func configure(_ setup: HelperSetupPayload) async throws {
        guard case .none = try await call(.configure, .configure(setup)) else { throw HelperXPCFailure.invalidMessage }
    }
    func exampleProposal() async throws -> Data {
        guard case .example(let bytes) = try await call(.example) else { throw HelperXPCFailure.invalidMessage }
        return bytes
    }
    func prepare(proposal: Data, handoff: Data?) async throws -> PolicyUIReview {
        let output: HelperOperationOutput
        if let handoff { output = try await call(.prepareHandoff, .handoff(handoff)) }
        else { output = try await call(.prepareProposal, .proposal(proposal)) }
        guard case .review(let review) = output else { throw HelperXPCFailure.invalidMessage }
        return try PolicyUIReview(id: review.handle, bytes: review.reviewBytes, fingerprint: review.fingerprint)
    }
    func approve(_ review: PolicyUIReview) async throws -> String {
        // Send only an opaque handle and the digest of the actual displayed text.
        let approval = HelperPolicyApproval(handle: review.id, displayedFingerprint: PolicyUIReview.digest(review.text))
        guard case .policyWrite(.policyApplied) = try await call(.approvePolicy, .approval(approval)) else {
            throw HelperXPCFailure.invalidMessage
        }
        return "Policy write confirmed. No device was enrolled or tagged."
    }
    func reconcile() async throws -> String {
        guard case .reconciliation(let observation) = try await call(.reconcile) else { throw HelperXPCFailure.invalidMessage }
        switch observation {
        case .matchesCandidate: return "Current policy matches the candidate."
        case .matchesPrior: return "Current policy matches the prior policy."
        case .matchesNeither: return "Current policy matches neither recorded hash."
        }
    }
    func discard() { transport.close() }
    func close() { transport.close() }
}

struct PolicyUIStatusFailure: Error, LocalizedError {
    let status: HelperSetupStatus
    var errorDescription: String? {
        switch status {
        case .legacyBlocked: return "Legacy setup requires a verified handoff. Replacement setup and policy writes remain blocked. No saved records were changed."
        case .storeUnavailable: return "The helper could not read protected setup. Do not overwrite or delete saved records."
        case .integrityUnverified: return "The helper could not verify local authority or journal integrity. Policy writes remain blocked."
        case .invalidConfiguration: return "The saved helper configuration could not be validated. No policy request was sent."
        case .configured, .notConfigured: return "The helper setup status was not accepted."
        }
    }
}

/// Existing Developer ID path only. The local-review factory never creates this.
@MainActor private final class DirectPolicyUIBackend: PolicyUIBackend {
    private let controller: LiveController
    private var pending: LiveReview?
    init() throws { controller = try LiveController() }
    func configured() async throws -> Bool { try controller.configured() }
    func configure(_ setup: HelperSetupPayload) async throws {
        try controller.configure(tailnet: setup.tailnet, vm: setup.proposalLabel, source: setup.sourceTag,
                                 readClientID: setup.readClientID, readSecret: setup.readSecret,
                                 writeClientID: setup.writeClientID, writeSecret: setup.writeSecret)
    }
    func exampleProposal() async throws -> Data { try controller.exampleProposal() }
    func prepare(proposal: Data, handoff: Data?) async throws -> PolicyUIReview {
        let review: LiveReview
        if let handoff { review = try await controller.prepare(handoff: handoff) }
        else { review = try await controller.prepare(proposal: proposal) }
        pending = review
        return try PolicyUIReview(id: review.id, bytes: Data(review.text.utf8), fingerprint: review.fingerprint)
    }
    func approve(_ review: PolicyUIReview) async throws -> String {
        guard let saved = pending, saved.id == review.id, saved.fingerprint == PolicyUIReview.digest(review.text),
              saved.text == review.text else { throw LiveFailure.obsolete }
        pending = nil
        return try await controller.execute(saved)
    }
    func reconcile() async throws -> String { try await controller.reconcile() }
    func discard() { pending = nil; controller.discard() }
    func close() { discard() }
}
