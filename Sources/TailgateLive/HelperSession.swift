import CryptoKit
import Foundation

/// A human-display payload, not authority. The helper retains the original
/// LiveReview and candidate. No credential, token, signature or trust object is
/// serialized here; callers cannot approve by sending a replacement policy.
public struct HelperPolicyReview: Codable, Equatable, Sendable {
    public let version: Int
    public let handle: UUID
    public let reviewBytes: Data
    public let fingerprint: String

    fileprivate init(handle: UUID, review: LiveReview) {
        version = 1
        self.handle = handle
        reviewBytes = Data(review.text.utf8)
        fingerprint = review.fingerprint
    }
}

/// Request approval for exactly the UTF-8 bytes actually displayed by the UI.
/// Matching this digest is necessary but not sufficient: Touch ID, freshness,
/// If-Match and the existing durable single-use journal remain in LiveController.
public struct HelperPolicyApproval: Codable, Equatable, Sendable {
    public let handle: UUID
    public let displayedFingerprint: String
    public init(handle: UUID, displayedFingerprint: String) {
        self.handle = handle
        self.displayedFingerprint = displayedFingerprint
    }
}

/// Closed proposal forms. There is no arbitrary URL, token request, storage-read
/// or caller-controlled LocalTrust/LiveReview operation across this interface.
public enum HelperPolicyProposal: Sendable {
    case json(Data)
    case handoff(Data)
}

/// One instance belongs to exactly one authenticated XPC connection. The XPC
/// owner must supply a synchronous peer/installer-generation check and call close
/// on interruption/invalidation. It must not share a controller with another
/// session. This type does not authenticate peers or initialize authority itself.
@MainActor public final class HelperPolicySession {
    private struct Pending {
        let handle: UUID
        let review: LiveReview
        let deadline: ContinuousClock.Instant
    }
    private let controller: LiveController
    private let validateSession: @MainActor () throws -> Void
    private let clock: () -> ContinuousClock.Instant
    private var pending: Pending?
    private var generation = UUID()
    private var closed = false

    public convenience init(controller: LiveController,
                            validateSession: @escaping @MainActor () throws -> Void) {
        self.init(controller: controller, validateSession: validateSession, clock: { .now })
    }
    // Offline fake-clock seam, not a remotely selectable deadline or authority.
    init(controller: LiveController, validateSession: @escaping @MainActor () throws -> Void,
         clock: @escaping () -> ContinuousClock.Instant) {
        self.controller = controller
        self.validateSession = validateSession
        self.clock = clock
    }

    private func check(_ expected: UUID) throws {
        guard !closed, generation == expected, !Task.isCancelled else { throw LiveFailure.obsolete }
        do { try validateSession() } catch { throw LiveFailure.obsolete }
    }
    private func checker(_ expected: UUID) -> @MainActor () throws -> Void {
        { [weak self] in
            guard let self else { throw LiveFailure.obsolete }
            try self.check(expected)
        }
    }

    public func configured() throws -> Bool {
        let expected = generation
        try check(expected)
        let result = try controller.configured()
        try check(expected)
        return result
    }
    public func exampleProposal() throws -> Data {
        let expected = generation
        try check(expected)
        let result = try controller.exampleProposal()
        try check(expected)
        return result
    }
    public func prepare(_ proposal: HelperPolicyProposal) async throws -> HelperPolicyReview {
        try check(generation)
        discard()
        let expected = generation
        let review: LiveReview
        switch proposal {
        case .json(let bytes):
            review = try await controller.prepare(proposal: bytes, sessionValidity: checker(expected))
        case .handoff(let bytes):
            review = try await controller.prepare(handoff: bytes, sessionValidity: checker(expected))
        }
        try check(expected)
        let retained = Pending(handle: UUID(), review: review, deadline: clock().advanced(by: .seconds(120)))
        pending = retained
        return HelperPolicyReview(handle: retained.handle, review: review)
    }
    public func approve(_ approval: HelperPolicyApproval) async throws -> String {
        try check(generation)
        // Consume on every approval attempt, including malformed digests. No retry
        // can reuse a handle after rejection, cancellation or unknown outcome.
        let retained = pending
        pending = nil
        guard let retained, retained.handle == approval.handle,
              retained.review.fingerprint == approval.displayedFingerprint,
              retained.review.fingerprint == Self.fingerprint(Data(retained.review.text.utf8)),
              clock() < retained.deadline else {
            controller.discard()
            throw LiveFailure.obsolete
        }
        let expected = generation
        // The injected checker is called again by the actual transport immediately
        // before dispatch, *after* OAuth acquisition. Once dispatch occurred the
        // controller must finish recording known/unknown outcome even if the UI
        // disconnects: never manufacture a rejection or roll back an applied write.
        return try await controller.execute(retained.review, sessionValidity: checker(expected))
    }
    public func reconcile() async throws -> String {
        try check(generation)
        discard()
        return try await controller.reconcile(sessionValidity: checker(generation))
    }
    public func discard() {
        generation = UUID()
        pending = nil
        controller.discard()
    }
    public func close() {
        closed = true
        discard()
    }
    private static func fingerprint(_ bytes: Data) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
}
