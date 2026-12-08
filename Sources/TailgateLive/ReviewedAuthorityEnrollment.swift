import CryptoKit
import Foundation

/// Implemented only by a helper-owned installer/cutover verifier. This protocol
/// has deliberately no production issuer, default implementation, wire decoder,
/// boolean factory or namespace-absence fallback. A verified install snapshot
/// alone is NOT write admission: independent legacy/write-resource evidence is
/// still required by its eventual issuer.
@MainActor protocol ReviewedAuthorityWriteAdmission {
    func validate() throws
}

/// A connection-lifetime guard, retained by every storage and key operation even
/// if a caller retains an authority after its enrollment owner has closed.
@MainActor final class ReviewedAuthorityLifetime {
    private let admission: ReviewedAuthorityWriteAdmission
    private let validateSession: @MainActor () throws -> Void
    private var closed = false

    init(admission: ReviewedAuthorityWriteAdmission,
         validateSession: @escaping @MainActor () throws -> Void) {
        self.admission = admission
        self.validateSession = validateSession
    }
    func close() { closed = true }
    func validate() throws {
        guard !closed, !Task.isCancelled else { throw HelperXPCFailure.staleGeneration }
        try validateSession()
        try admission.validate()
        // Trusted inspection may itself observe/revoke the connection.
        guard !closed, !Task.isCancelled else { throw HelperXPCFailure.staleGeneration }
        try validateSession()
    }
}

/// All protected mutations (journal as well as setup), reads and interactive key
/// calls share the same live admission. Failure preserves every durable prefix;
/// no cleanup, unlock, re-enrollment or state inference is performed here.
@MainActor struct ReviewedAuthorityStorage: PilotAuthorityStorage {
    let base: PilotAuthorityStorage
    let lifetime: ReviewedAuthorityLifetime
    func get(_ slot: String) throws -> Data {
        try lifetime.validate()
        let result = try base.get(slot)
        try lifetime.validate()
        return result
    }
    func add(_ slot: String, _ value: Data) throws {
        try lifetime.validate(); try base.add(slot, value); try lifetime.validate()
    }
    func replace(_ slot: String, _ value: Data) throws {
        try lifetime.validate(); try base.replace(slot, value); try lifetime.validate()
    }
    func delete(_ slot: String) throws {
        try lifetime.validate(); try base.delete(slot); try lifetime.validate()
    }
}

@MainActor struct ReviewedAuthorityKeys: PilotAuthorityKeys {
    let base: PilotAuthorityKeys
    let lifetime: ReviewedAuthorityLifetime
    func enroll() throws -> (wrapped: Data, publicKey: Data) {
        try lifetime.validate()
        let result = try base.enroll()
        try lifetime.validate()
        return result
    }
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data {
        try lifetime.validate()
        let result = try base.sign(wrapped: wrapped, publicKey: publicKey, message: message, reason: reason)
        try lifetime.validate()
        return result
    }
}

/// Explicit enrollment only: constructing this object, previewing a rule or
/// checking reader access cannot provision keys. The production runtime does not
/// yet invoke this seam; no production admission issuer currently exists.
@MainActor final class ReviewedAuthorityEnrollment {
    private enum State { case idle, enrolling, ready, closed }
    private var state = State.idle
    private let lifetime: ReviewedAuthorityLifetime
    private let makeAuthority: @MainActor (ReviewedAuthorityLifetime) throws -> PilotAuthority
    private(set) var ready: PilotAuthority?

    convenience init(admission: ReviewedAuthorityWriteAdmission,
                     source: @escaping HelperXPCSnapshotSource,
                     validateSession: @escaping @MainActor () throws -> Void) {
        self.init(admission: admission, validateSession: validateSession, makeAuthority: { lifetime in
            try PilotAuthority.reviewedHelper(source: source, lifetime: lifetime)
        })
    }

    /// Offline injection only, never selectable by an XPC input or runtime flag.
    init(admission: ReviewedAuthorityWriteAdmission,
         validateSession: @escaping @MainActor () throws -> Void,
         makeAuthority: @escaping @MainActor (ReviewedAuthorityLifetime) throws -> PilotAuthority) {
        lifetime = ReviewedAuthorityLifetime(admission: admission, validateSession: validateSession)
        self.makeAuthority = makeAuthority
    }

    func close() {
        lifetime.close()
        ready = nil
        state = .closed
    }

    /// The helper supplies its locally trusted saved setup. Neither encoded
    /// configuration nor a credential is returned to the UI. The configuration
    /// digest is checked against the authority's journal-backed stored bytes.
    @discardableResult
    func enroll(loadConfiguration: @MainActor () throws -> HelperSetupPayload) throws -> PilotAuthority {
        guard state == .idle else { throw HelperXPCFailure.rejected }
        state = .enrolling
        var succeeded = false
        defer { if !succeeded { close() } }
        try lifetime.validate()
        let setup = try loadConfiguration()
        try lifetime.validate()
        let configuration = Configuration(tailnet: setup.tailnet, vm: setup.proposalLabel,
            source: setup.sourceTag, readID: setup.readClientID, readSecret: setup.readSecret,
            writeID: setup.writeClientID, writeSecret: setup.writeSecret, nodeKey: nil)
        try configuration.validate()
        let bytes = try JSONEncoder().encode(configuration)
        try lifetime.validate()
        let authority = try makeAuthority(lifetime)
        try lifetime.validate()
        try authority.store(slot: "configuration", value: bytes, validateProvisioning: lifetime.validate)
        try lifetime.validate()
        let saved = try authority.load(slot: "configuration")
        guard SHA256.hash(data: saved) == SHA256.hash(data: bytes) else { throw MacTrustError.keyChanged }
        try authority.assertNoUnresolvedIntents()
        try lifetime.validate()
        ready = authority
        state = .ready
        succeeded = true
        return authority
    }
}
