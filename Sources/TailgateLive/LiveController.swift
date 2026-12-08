import CryptoKit
import Foundation
import TailgateCore

public enum LiveFailure: String, LocalizedError {
    case untrusted = "Live mode requires the verified installed release or the certificate- and build-pinned local pilot app."
    case settings = "Configuration is missing, invalid, already provisioned, or inaccessible. Use separate, narrowly scoped reader and writer clients."
    case setupTailnet = "Tailnet ID is invalid. Use the exact API Tailnet ID from Tailscale Settings, not a URL, display name, or the default alias. Remove spaces and line breaks."
    case setupVM = "Proposal label must be 1–64 lowercase letters, digits, or hyphens, start with a letter, and end with a letter or digit."
    case setupSource = "Source tag must start with tag: followed by 1–48 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter or digit."
    case setupNodeKey = "A legacy saved device binding is invalid. Do not modify or replace its protected records."
    case setupReadIDLength = "Read client ID must contain 1–256 ASCII characters."
    case setupReadIDCharacters = "Read client ID must contain only printable ASCII characters, without spaces or line breaks."
    case setupReadSecretLength = "Read client secret must contain 1–1024 ASCII characters."
    case setupReadSecretCharacters = "Read client secret must contain only printable ASCII characters, without spaces or line breaks."
    case setupWriteIDLength = "Write client ID must contain 1–256 ASCII characters."
    case setupWriteIDCharacters = "Write client ID must contain only printable ASCII characters, without spaces or line breaks."
    case setupWriteSecretLength = "Write client secret must contain 1–1024 ASCII characters."
    case setupWriteSecretCharacters = "Write client secret must contain only printable ASCII characters, without spaces or line breaks."
    case setupSameIDs = "Read and write client IDs must be different. Create two separate OAuth clients."
    case setupSameSecrets = "Read and write client secrets must be different. Check that each secret belongs to its separate OAuth client."
    case setupAlreadyProvisioned = "A readable, locally valid setup already exists. This form cannot overwrite it; credential rotation requires a separately reviewed action."
    case setupSaveUnconfirmed = "Keychain setup save was not confirmed. Some setup records may have been stored. Do not delete or overwrite them; check the saved setup before trying again."
    case setupReadUnconfirmed = "Saved setup could not be read and verified. This does not establish whether setup is absent or complete. No saved records were changed."
    case busy = "Another operation is in progress."
    case blocked = "An unresolved write or an unavailable journal blocks new writes. Use read-only reconciliation."
    case invalid = "Unsupported policy, proposal, or occupied tag. Nothing was applied. See the supported policy subset."
    case keyDisabled = "Live key issuance is disabled. No key was minted and no policy changed. Submit a separate browser-mode proposal instead."
    case read = "Could not verify the policy or complete device inventory. No write was authorized from these reads."
    case validation = "Tailscale did not validate the candidate. Check the allow/deny tests and read-client scope. No policy write was attempted."
    case obsolete = "The review expired, was replaced, or was already consumed. Prepare a new review."
    case signature = "Biometric signing failed, was cancelled, or could not be verified. No policy write was attempted."
    case stale = "Policy or inventory changed. The plan cannot proceed; fetch and review again."
    case unknown = "Policy write outcome unconfirmed. No retry or rollback. Reconcile and inspect the tailnet audit log."
    case noReceipt = "No readable local write receipt; nothing was retried."
    case enrollment = "Enrollment cannot be confirmed from the current authorized inventory and reviewed policy. No enrollment action was taken."
    public var errorDescription: String? { rawValue }
}

private func hash(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }

@MainActor protocol LocalTrust {
    func store(slot: String, value: Data) throws
    func load(slot: String) throws -> Data
    func sign(message: Data, reason: String) async throws -> Data
    func verify(message: Data, signature: Data) throws
    func reserveIntent(id: UUID, digest: Data) throws
    func finishIntent(id: UUID, outcome: String) throws
    func assertNoUnresolvedIntents() throws
    func unresolvedID() throws -> UUID?
    func unresolvedDigest() throws -> Data?
    func hasApplied(id: UUID, digest: Data) throws -> Bool
}
extension MacTrust: LocalTrust {}
protocol LiveAPI {
    func getPolicy(using: OAuthCredential) async throws -> PolicySnapshot
    func validate(_ candidate: Data, using: OAuthCredential) async throws
    func apply(_ candidate: Data, ifMatch: String, using: OAuthCredential, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> PolicySnapshot
    func devices(using: OAuthCredential) async throws -> [TailnetDevice]
}
extension TailnetAPI: LiveAPI {}

public struct LiveReview: Identifiable, Sendable {
    public let id: UUID
    public let text: String
    public let fingerprint: String
    fileprivate init(id: UUID, text: String) { self.id = id; self.text = text; self.fingerprint = hash(Data(text.utf8)) }
}
// Helper enrollment and controller decoding must agree on the exact stored schema.
// Module-internal only; never transport this writer-bearing value over XPC.
struct Configuration: Codable {
    let tailnet, vm, source, readID, readSecret, writeID, writeSecret: String
    // Read legacy pinned setups without rewriting immutable Keychain configuration.
    // New policy-only setup never supplies or stores a device identity.
    let nodeKey: String?
    var reader: OAuthCredential { .init(clientID: readID, secret: readSecret) }
    var writer: OAuthCredential { .init(clientID: writeID, secret: writeSecret) }
    func validate() throws {
        try PolicySetupValidation.validate(tailnet: tailnet, vm: vm, source: source, nodeKey: nodeKey,
            readID: readID, readSecret: readSecret, writeID: writeID, writeSecret: writeSecret)
    }
}

/// One local shape contract shared by the controller and helper-only reader setup.
/// Constructing/validating fields never opens storage or acquires an OAuth token.
enum PolicySetupValidation {
    static func validate(tailnet: String, vm: String, source: String, nodeKey: String? = nil,
                         readID: String, readSecret: String, writeID: String, writeSecret: String) throws {
        guard Compiler.validVM(vm) else { throw LiveFailure.setupVM }
        guard Compiler.validSource(source) else { throw LiveFailure.setupSource }
        if let nodeKey {
            do { _ = try EnrollmentVMBinding(label: vm, nodeKey: nodeKey) }
            catch { throw LiveFailure.setupNodeKey }
        }
        do { _ = try TailnetAPI(tailnet: tailnet) } // Shape only; no connection.
        catch { throw LiveFailure.setupTailnet }
        func credential(_ value: String, maximum: Int, length: LiveFailure, characters: LiveFailure) throws {
            guard (1...maximum).contains(value.utf8.count) else { throw length }
            guard value.utf8.allSatisfy({ (33...126).contains($0) }) else { throw characters }
        }
        try credential(readID, maximum: 256, length: .setupReadIDLength, characters: .setupReadIDCharacters)
        try credential(readSecret, maximum: 1024, length: .setupReadSecretLength, characters: .setupReadSecretCharacters)
        try credential(writeID, maximum: 256, length: .setupWriteIDLength, characters: .setupWriteIDCharacters)
        try credential(writeSecret, maximum: 1024, length: .setupWriteSecretLength, characters: .setupWriteSecretCharacters)
        guard readID != writeID else { throw LiveFailure.setupSameIDs }
        guard readSecret != writeSecret else { throw LiveFailure.setupSameSecrets }
    }
}
private struct Prepared {
    let review: LiveReview, proposal: Data, candidate: Data, etag: String, baseHash: String, tag: String
    let cfgStamp: String, deadline: ContinuousClock.Instant
}
private struct Receipt: Codable {
    // Absent in historical pinned receipts. v2 is explicitly policy-only.
    let version: Int?
    let id: UUID, fingerprint: String, tailnet: String, vm: String, nodeKey: String?, tag: String
    let baseETag: String, baseHash: String, candidateHash: String
    var postETag: String?, appliedAt: Date?
    // POST acknowledgement is not a reader observation. Optional for historical receipts.
    var postAcknowledgedAt: Date?, readbackETag: String?
}

/// The CLI does not depend on this module. Production construction has no source of
/// authority except the verifier selected for this signed bundle. Test doubles are internal.
@MainActor public final class LiveController {
    private let trust: LocalTrust, makeAPI: (String) throws -> LiveAPI
    private let clock: () -> ContinuousClock.Instant
    private var generation = UUID(), busy = false
    private var pending: Prepared?
    public convenience init() throws {
        do { self.init(trust: try AuthoritySelector.open(), makeAPI: { try TailnetAPI(tailnet: $0) }, clock: { .now }) }
        catch { throw LiveFailure.untrusted }
    }
    init(trust: LocalTrust, makeAPI: @escaping (String) throws -> LiveAPI, clock: @escaping () -> ContinuousClock.Instant) {
        self.trust = trust; self.makeAPI = makeAPI; self.clock = clock
    }
    public func discard() { generation = UUID(); pending = nil }
    private func start() throws { guard !busy else { throw LiveFailure.busy }; busy = true }
    private func clearJournal() throws {
        do { try trust.assertNoUnresolvedIntents() } catch { throw LiveFailure.blocked }
    }
    private func verifyStoredConfiguration() throws {
        let bytes = try trust.load(slot: "configuration")
        let stored = try JSONDecoder().decode(Configuration.self, from: bytes)
        try stored.validate()
    }
    public func configured() throws -> Bool {
        let bytes: Data
        do { bytes = try trust.load(slot: "configuration") }
        catch MacTrustError.missing { return false }
        catch {
            // Use only the snapshot from this existing read. No probing/fallbacks.
            if let failure = (trust as? SavedSetupReadDiagnosing)?.savedSetupReadFailure { throw failure }
            switch error as? MacTrustError {
            case .keyChanged?, .unresolvedIntent?: throw SavedSetupReadFailure.authority
            case .unavailable?, .untrustedApplication?: throw SavedSetupReadFailure.store(nil)
            default: throw SavedSetupReadFailure.unconfirmed
            }
        }
        let stored: Configuration
        do { stored = try JSONDecoder().decode(Configuration.self, from: bytes) }
        catch { throw SavedSetupReadFailure.encoding }
        do { try stored.validate() }
        catch { throw SavedSetupReadFailure.validation(error) }
        return true
    }
    public func configure(tailnet: String, vm: String, source: String, readClientID: String, readSecret: String, writeClientID: String, writeSecret: String) throws {
        try start(); defer { busy = false }; discard(); try clearJournal()
        let c = Configuration(tailnet: tailnet, vm: vm, source: source, readID: readClientID, readSecret: readSecret, writeID: writeClientID, writeSecret: writeSecret, nodeKey: nil)
        try c.validate() // Specific local input errors precede every store attempt.
        do { try trust.store(slot: "configuration", value: JSONEncoder().encode(c)) }
        catch let error as MacTrustError where error == .alreadyProvisioned || error == .replay {
            // PilotAuthority may report a duplicate setup marker before onboarding
            // completed. A duplicate alone is not evidence of a usable saved setup.
            do { try verifyStoredConfiguration() }
            catch { throw LiveFailure.setupSaveUnconfirmed }
            throw LiveFailure.setupAlreadyProvisioned
        }
        catch { throw LiveFailure.setupSaveUnconfirmed }
    }
    /// Generate a proposal from operator-provisioned selectors. No HTTP, signature, or policy mutation.
    public func exampleProposal() throws -> Data {
        let (c, _, _) = try context()
        let tag = "tag:workload-pilot-" + UUID().uuidString.lowercased().prefix(8)
        let grant: [String: Any] = ["src":c.source, "dst":tag, "protocol":"tcp", "ports":[443]]
        let tests: [String: Any] = ["src":c.source, "dst":tag, "protocol":"tcp", "allow":[443], "deny":[22,80]]
        let value: [String: Any] = ["version":1, "vm":c.vm, "mode":"browser", "tag":tag, "grants":[grant], "tests":[tests]]
        return try JSONSerialization.data(withJSONObject:value, options:[.sortedKeys,.prettyPrinted,.withoutEscapingSlashes])
    }
    private func context() throws -> (Configuration, LiveAPI, String) {
        do {
            let bytes = try trust.load(slot: "configuration"), c = try JSONDecoder().decode(Configuration.self, from: bytes)
            try c.validate(); return (c, try makeAPI(c.tailnet), hash(bytes))
        } catch { throw LiveFailure.settings }
    }
    private func compile(_ proposal: Data, _ base: Data, _ devices: [TailnetDevice], _ c: Configuration) throws -> CompiledPolicy {
        let p: CompiledPolicy
        do { p = try Compiler.compileLive(proposal: proposal, base: base, vm: c.vm, source: c.source, occupiedTags: Set(devices.flatMap(\.tags))) }
        catch { throw LiveFailure.invalid }
        guard p.mode == "browser" else { throw LiveFailure.keyDisabled }
        return p
    }
    public func prepare(proposal: Data) async throws -> LiveReview {
        try await prepare(proposal: proposal, sessionValidity: {})
    }
    public func prepare(handoff: Data) async throws -> LiveReview {
        try await prepare(handoff: handoff, sessionValidity: {})
    }
    func prepare(proposal: Data, sessionValidity: @escaping @MainActor () throws -> Void) async throws -> LiveReview {
        try await prepare(proposal: proposal, purpose: nil, sessionValidity: sessionValidity)
    }
    func prepare(handoff: Data, sessionValidity: @escaping @MainActor () throws -> Void) async throws -> LiveReview {
        try checkSession(sessionValidity)
        discard()
        let envelope: AgentHandoff
        do { envelope = try AgentHandoff.decode(handoff) } catch { throw LiveFailure.invalid }
        return try await prepare(proposal: envelope.proposal, purpose: envelope.purpose, sessionValidity: sessionValidity)
    }
    // The peer/installer check is synchronous on MainActor, including the final
    // transport callback. Never propagate arbitrary errors from integration code.
    private func checkSession(_ sessionValidity: @MainActor () throws -> Void) throws {
        guard !Task.isCancelled else { throw LiveFailure.obsolete }
        do { try sessionValidity() } catch { throw LiveFailure.obsolete }
    }
    private func prepare(proposal: Data, purpose: String?, sessionValidity: @escaping @MainActor () throws -> Void) async throws -> LiveReview {
        try start(); defer { busy = false }
        try checkSession(sessionValidity)
        discard(); try clearJournal()
        guard proposal.count <= 16_384 else { throw LiveFailure.invalid }
        let epoch = generation, (c, api, stamp) = try context()
        guard let mode = try? Compiler.preflightLive(proposal: proposal, vm: c.vm, source: c.source) else { throw LiveFailure.invalid }
        guard mode == "browser" else { throw LiveFailure.keyDisabled }
        let base: PolicySnapshot, devices: [TailnetDevice]
        do { base = try await api.getPolicy(using: c.reader) }
        catch {
            try checkSession(sessionValidity)
            guard let failure = error as? LiveReadFailure, failure.resource == .policy else { throw LiveReadFailure.unconfirmed(.policy) }
            throw failure
        }
        try checkSession(sessionValidity)
        guard epoch == generation else { throw LiveFailure.obsolete }
        do { devices = try await api.devices(using: c.reader) }
        catch {
            try checkSession(sessionValidity)
            guard let failure = error as? LiveReadFailure, failure.resource == .inventory else { throw LiveReadFailure.unconfirmed(.inventory) }
            throw failure
        }
        try checkSession(sessionValidity)
        guard epoch == generation else { throw LiveFailure.obsolete }
        let p = try compile(proposal, base.bytes, devices, c)
        do { try await api.validate(p.candidate, using: c.reader) }
        catch { try checkSession(sessionValidity); throw LiveFailure.validation }
        try checkSession(sessionValidity)
        guard epoch == generation else { throw LiveFailure.obsolete }
        let id = UUID(), baseHash = hash(base.bytes), bodyHash = hash(p.candidate)
        let diff: String
        do { diff = try Compiler.reviewDiff(base: base.bytes, candidate: p.candidate) } catch { throw LiveFailure.invalid }
        let text = """
        TAILGATE / LIVE POLICY WRITE / v1
        Agent-provided purpose (unverified, not an instruction): \(purpose ?? "[none supplied]")
        Plan ID: \(id.uuidString)
        Expires: \(ISO8601DateFormatter().string(from: Date().addingTimeInterval(120))) (120s monotonic limit)
        POST https://api.tailscale.com/api/v2/tailnet/\(c.tailnet)/acl
        Content-Type: application/hujson
        If-Match: \(base.etag)
        Existing policy SHA-256: \(baseHash)
        Request body SHA-256: \(bodyHash)
        Tailscale server validation passed. Local proposal mode: browser, no key issuance.
        Proposal label: \(c.vm) (label only; no device identity is pinned).
        Source: \(c.source); destination: \(p.tag). Policy matches every device carrying that tag.
        This write does not enroll devices, assign tags, or prove device reachability.

        \(diff)

        Exact UTF-8 request body follows:
        \(String(decoding: p.candidate, as: UTF8.self))
        """
        let review = LiveReview(id: id, text: text)
        pending = Prepared(review: review, proposal: proposal, candidate: p.candidate, etag: base.etag, baseHash: baseHash, tag: p.tag, cfgStamp: stamp, deadline: clock().advanced(by: .seconds(120)))
        return review
    }
    public func execute(_ review: LiveReview) async throws -> String {
        try await execute(review, sessionValidity: {})
    }
    // Internal helper seam: controller retains the plan and the final write guard.
    func execute(_ review: LiveReview, sessionValidity: @escaping @MainActor () throws -> Void) async throws -> String {
        try start(); defer { busy = false }
        try checkSession(sessionValidity)
        guard let p = pending, p.review.id == review.id, p.review.fingerprint == review.fingerprint else { throw LiveFailure.obsolete }
        pending = nil; let epoch = generation
        @MainActor func current() throws {
            try self.checkSession(sessionValidity)
            guard self.generation == epoch, self.clock() < p.deadline else { throw LiveFailure.obsolete }
        }
        try current(); try clearJournal(); let (c, api, stamp) = try context()
        guard stamp == p.cfgStamp else { throw LiveFailure.obsolete }
        let message = Data(p.review.text.utf8)
        try current()
        do {
            let sig = try await trust.sign(message: message, reason: "Approve one Tailscale policy write [\(p.review.fingerprint.prefix(16))]")
            try current()
            try trust.verify(message: message, signature: sig)
        } catch { try current(); throw LiveFailure.signature }
        try current(); let base: PolicySnapshot, devices: [TailnetDevice]
        do {
            base = try await api.getPolicy(using: c.reader)
            try current()
            devices = try await api.devices(using: c.reader)
        } catch { try current(); throw LiveFailure.read }
        try current(); guard base.etag == p.etag, hash(base.bytes) == p.baseHash,
            let fresh = try? compile(p.proposal, base.bytes, devices, c), fresh.candidate == p.candidate else { throw LiveFailure.stale }
        var receipt = Receipt(version: 2, id: review.id, fingerprint: review.fingerprint, tailnet: c.tailnet, vm: c.vm, nodeKey: nil, tag: p.tag, baseETag: p.etag, baseHash: p.baseHash, candidateHash: hash(p.candidate))
        try current()
        do {
            try trust.reserveIntent(id: review.id, digest: Data(SHA256.hash(data: message)))
            try save(receipt)
        } catch { throw LiveFailure.blocked }
        // From here the write is considered in flight. No network error is retried.
        let post: PolicySnapshot
        do { post = try await api.apply(p.candidate, ifMatch: p.etag, using: c.writer, beforeDispatch: current) }
        catch {
            if (error as? TailnetAPIError) == .notDispatched {
                do { try trust.finishIntent(id: review.id, outcome: "rejected") } catch { throw LiveFailure.blocked }
                throw LiveFailure.obsolete
            }
            if (error as? TailnetAPIError) == .stalePolicy {
                try? trust.finishIntent(id: review.id, outcome: "rejected"); throw LiveFailure.stale
            }
            try? trust.finishIntent(id: review.id, outcome: "unknown"); throw LiveFailure.unknown
        }
        guard TailnetAPI.isStrongETag(post.etag), post.etag != p.etag, post.bytes == p.candidate else {
            try? trust.finishIntent(id: review.id, outcome: "unknown"); throw LiveFailure.unknown
        }
        @MainActor func confirmable() throws {
            try current()
            guard hash(try self.trust.load(slot: "configuration")) == p.cfgStamp else { throw LiveFailure.obsolete }
        }
        do {
            try confirmable()
            // Persist the acknowledgement without resolving the intent. A crash,
            // cancellation, or failed GET from here leaves recovery evidence and
            // the outstanding lock; POST bytes alone never confirm application.
            receipt.postETag = post.etag; receipt.postAcknowledgedAt = Date()
            try save(receipt)
            try confirmable()
            let observed = try await api.getPolicy(using: c.reader)
            try confirmable()
            guard TailnetAPI.isStrongETag(observed.etag), observed.etag == post.etag,
                  observed.bytes == p.candidate else { throw LiveFailure.unknown }
            // An intervening policy version, even one with identical bytes, is
            // not this write's readback. Only the acknowledged version qualifies.
            receipt.readbackETag = observed.etag; receipt.appliedAt = Date()
            try save(receipt)
            try trust.finishIntent(id: review.id, outcome: "applied")
        } catch {
            try? trust.finishIntent(id: review.id, outcome: "unknown")
            throw LiveFailure.unknown
        }
        return "Policy write confirmed. No key was issued. No device was enrolled or tagged, and device reachability was not verified."
    }
    private func save(_ r: Receipt) throws { try trust.store(slot: "receipt", value: JSONEncoder().encode(r)) }
    private func loadReceipt(_ c: Configuration) throws -> Receipt {
        guard let data = try? trust.load(slot: "receipt"), let r = try? JSONDecoder().decode(Receipt.self, from: data),
              r.tailnet == c.tailnet, r.vm == c.vm,
              r.version == nil || r.version == 1 || r.version == 2,
              r.nodeKey == nil || r.nodeKey == c.nodeKey,
              r.version != 2 || r.nodeKey == nil else { throw LiveFailure.noReceipt }
        return r
    }
    /// Observes; never clears locks, attributes a remote change to us, or retries writes.
    public func reconcile() async throws -> String {
        try await reconcile(sessionValidity: {})
    }
    func reconcile(sessionValidity: @escaping @MainActor () throws -> Void) async throws -> String {
        try start(); defer { busy = false }
        try checkSession(sessionValidity)
        let (c, api, _) = try context(), r = try loadReceipt(c)
        func matchedLock() throws -> Bool {
            do {
                let id = try trust.unresolvedID(), digest = try trust.unresolvedDigest()
                if id == nil && digest == nil { return false }
                guard id == r.id, let digest, digest.map({ String(format: "%02x", $0) }).joined() == r.fingerprint else { throw LiveFailure.noReceipt }
                return true
            } catch { throw LiveFailure.noReceipt }
        }
        let unresolved = try matchedLock()
        let current: PolicySnapshot
        do { current = try await api.getPolicy(using: c.reader) }
        catch { try checkSession(sessionValidity); throw LiveFailure.read }
        try checkSession(sessionValidity)
        guard try matchedLock() == unresolved, try loadReceipt(c).id == r.id else { throw LiveFailure.noReceipt }
        let observed = hash(current.bytes)
        let status = observed == r.candidateHash ? "Current policy matches the candidate." : observed == r.baseHash ? "Current policy matches the prior policy." : "Current policy matches neither recorded hash."
        return status + (unresolved ? " An unresolved journal entry still blocks writes. Inspect the authoritative audit trail; no automatic retry, unlock, or rollback." : " No outstanding write lock. No changes made.")
    }
    /// Read-only compatibility for historical pin-bearing signed receipts only.
    /// New policy-only setup, reviews and receipts never establish enrollment.
    public func checkEnrollment() async throws -> String {
        try start(); defer { busy = false }; try clearJournal(); let (c, api, _) = try context(), r = try loadReceipt(c)
        // Policy-only receipts cannot prove enrollment. Require the independent
        // legacy pin covered by the signed review, never infer it from tags/names.
        guard r.version != 2, let nodeKey = c.nodeKey, r.nodeKey == nodeKey,
              let stamp = r.postETag, let when = r.appliedAt, r.fingerprint.count == 64 else { throw LiveFailure.enrollment }
        let hex = Array(r.fingerprint.utf8)
        guard hex.count == 64 else { throw LiveFailure.enrollment }
        let bytes = stride(from: 0, to: hex.count, by: 2).compactMap { UInt8(String(decoding: hex[$0..<$0+2], as: UTF8.self), radix: 16) }
        guard bytes.count == 32, (try? trust.hasApplied(id: r.id, digest: Data(bytes))) == true else { throw LiveFailure.enrollment }
        do {
            let plan = try BrowserEnrollmentPlan(reviewID: r.id, tailnet: c.tailnet, reviewedPlanSHA256: r.fingerprint, appliedPolicySHA256: r.candidateHash, postApplyETag: stamp, binding: EnrollmentVMBinding(label: c.vm, nodeKey: nodeKey), expectedTag: r.tag, startedAt: when)
            guard Date() < plan.deadline else { throw LiveFailure.enrollment }
            let a = try await api.getPolicy(using: c.reader), list = try await api.devices(using: c.reader), observedAt = Date(), b = try await api.getPolicy(using: c.reader)
            let snap = EnrollmentSnapshot(tailnet: c.tailnet, policyETagBefore: a.etag, policyETagAfter: b.etag, policySHA256Before: hash(a.bytes), policySHA256After: hash(b.bytes), devices: list.map { .init(id: $0.id, nodeKey: $0.nodeKey, tags: $0.tags, authorized: $0.authorized) }, observedAt: observedAt)
            var monitor = BrowserEnrollmentMonitor(plan: plan)
            switch monitor.inspect(snap, now: Date()) {
            case .verified: return "Observed authorized pinned node with exactly the approved tag, under the applied policy."
            case .waiting(let why): return why.rawValue
            case .stopped: throw LiveFailure.enrollment
            }
        } catch { throw LiveFailure.enrollment }
    }
}
