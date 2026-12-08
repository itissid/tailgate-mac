import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// add is durable, atomic and create-only across processes. Absence and duplicate
/// must be reported as MacTrustError.missing and MacTrustError.replay respectively.
@MainActor protocol PilotAuthorityStorage {
    func get(_ slot: String) throws -> Data
    func add(_ slot: String, _ value: Data) throws
    func replace(_ slot: String, _ value: Data) throws
    func delete(_ slot: String) throws
}
extension PilotItems: PilotAuthorityStorage {}

@MainActor protocol PilotAuthorityKeys {
    func enroll() throws -> (wrapped: Data, publicKey: Data)
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data
}

/// No evaluatePolicy preauthorization, password fallback, reusable context, or
/// alternate private-key path. Creation is reachable only from explicit store.
@MainActor private struct PilotEnclaveKeys: PilotAuthorityKeys {
    private func context(reason: String, noUI: Bool) throws -> LAContext {
        let context = LAContext()
        context.localizedFallbackTitle = ""
        context.localizedCancelTitle = "Cancel"
        context.localizedReason = reason
        context.touchIDAuthenticationAllowableReuseDuration = 0
        context.interactionNotAllowed = noUI
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil),
              context.biometryType == .touchID else {
            context.invalidate(); throw MacTrustError.biometricUnavailable
        }
        return context
    }
    func enroll() throws -> (wrapped: Data, publicKey: Data) {
        let creation = try context(reason: "Set up Tailgate approval", noUI: true)
        defer { creation.invalidate() }
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                  [.privateKeyUsage, .biometryCurrentSet], &error) else { throw MacTrustError.unavailable }
        do {
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access, authenticationContext: creation)
            return (key.dataRepresentation, key.publicKey.x963Representation)
        } catch { throw MacTrustError.unavailable }
    }
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data {
        let fresh = try context(reason: reason, noUI: false)
        defer { fresh.invalidate() }
        do {
            let restored = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: wrapped, authenticationContext: fresh)
            guard restored.publicKey.x963Representation == publicKey else { throw MacTrustError.keyChanged }
            return try restored.signature(for: message).rawRepresentation
        } catch MacTrustError.keyChanged { throw MacTrustError.keyChanged }
        catch { throw MacTrustError.signatureFailed }
    }
}

/// Private, explicit pilot setup; no migration from MacTrust or the probe files.
/// Configuration and lookup-reader are create-only. The first store of either is
/// onboarding; any interrupted setup is permanently blocked, never repaired here.
///
/// Protected enrollment and numbered create-only head anchors detect missing
/// key/pin, deleted history, deleted active locks and a rewound head while its next
/// anchor survives. Every completed record is checked back to genesis. These are
/// NOT a hardware monotonic counter: deleting/rolling back ALL protected evidence
/// (including setup and future anchors) is indistinguishable from a fresh install
/// or an older consistent snapshot. PilotItems must protect records from the
/// caller; independent nonrollbackable evidence is needed to defeat that threat.
@MainActor public final class PilotAuthority: LocalTrust, LookupTrust, SavedSetupReadDiagnosing {
    private let items: PilotAuthorityStorage
    private let keys: PilotAuthorityKeys
    private(set) var savedSetupReadFailure: SavedSetupReadFailure?
    private var observingSavedSetupRead = false
    private static let setupSlot = "pilot-setup-v1"
    private static let enrolledSlot = "pilot-enrolled-v1"
    private static let keySlot = "pilot-wrapped-key-v1"
    private static let pinSlot = "pilot-public-pin-v1"
    private static let headSlot = "pilot-journal-head-v1"
    private static let activeSlot = "pilot-intent-active-v1"

    public convenience init() throws {
        // Identity validation MUST precede even constructing a storage object.
        _ = try LocalInstall.validate()
        self.init(items: try PilotItems(), keys: PilotEnclaveKeys())
    }
    /// Reviewed successor only. No default namespace, local UI authority,
    /// legacy fallback or admission issuer is selected by this construction.
    /// Keeping the guard underneath the authority covers every journal mutation
    /// and checks again after any interactive Secure Enclave operation returns.
    static func reviewedHelper(source: @escaping HelperXPCSnapshotSource,
                               lifetime: ReviewedAuthorityLifetime) throws -> PilotAuthority {
        try lifetime.validate()
        let items = try PilotItems(previewHelperSource: source)
        try lifetime.validate()
        return PilotAuthority(items: ReviewedAuthorityStorage(base: items, lifetime: lifetime),
            keys: ReviewedAuthorityKeys(base: PilotEnclaveKeys(), lifetime: lifetime))
    }

    // Internal injection is for offline tests, not an alternate public authority.
    init(items: PilotAuthorityStorage, keys: PilotAuthorityKeys) {
        self.items = items; self.keys = keys
    }

    private struct Setup: Codable {
        let version: Int
        let nonce: UUID
        let slot: String
        let digest: Data
    }
    private struct Enrollment: Codable {
        let setupHash: Data
        let wrappedHash: Data
        let pinHash: Data
        let initialHeadHash: Data
    }
    private struct Tip: Codable, Equatable {
        let count: UInt64
        let id: UUID?
        let hash: Data
    }
    private struct Lease: Codable, Equatable {
        let kind: String
        let id: UUID
        let digest: Data
        let headHash: Data
    }
    private struct Head: Codable {
        var revision: UInt64
        var tip: Tip
        var pending: Lease?
        var pendingResult: Data?
        var configurations: [String: Data]
    }
    private struct Intent: Codable {
        let id: UUID
        let digest: Data
        let previous: Tip
    }
    private struct Result: Codable {
        let id: UUID
        let digest: Data
        let intentHash: Data
        let outcome: String
    }
    private struct State {
        let wrapped: Data
        let pin: Data
        let headBytes: Data
        let head: Head
        let active: Lease?
        let history: [UUID: Result]
    }
    private func hash(_ data: Data) -> Data { Data(SHA256.hash(data: data)) }
    private func encode<T: Encodable>(_ value: T) throws -> Data {
        let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(value)
    }
    private func decode<T: Decodable>(_ type: T.Type, _ bytes: Data) throws -> T {
        guard (1...65_536).contains(bytes.count) else { throw MacTrustError.unavailable }
        do { return try JSONDecoder().decode(type, from: bytes) }
        catch { throw MacTrustError.unavailable }
    }
    private func readItem(_ slot: String) throws -> Data {
        do { return try items.get(slot) }
        catch {
            // Missing may be expected by optional(); incomplete authority remains
            // an integrity failure when load() catches the eventual invariant.
            if observingSavedSetupRead, (error as? MacTrustError) != .missing {
                savedSetupReadFailure = .store((items as? PilotStoreDiagnosticProviding)?.savedSetupStoreDiagnostic)
            }
            throw error
        }
    }
    private func optional(_ slot: String) throws -> Data? {
        do { return try readItem(slot) } catch MacTrustError.missing { return nil }
    }
    private func intentSlot(_ id: UUID) -> String { "pilot-intent-" + id.uuidString.lowercased() }
    private func resultSlot(_ id: UUID) -> String { "pilot-result-" + id.uuidString.lowercased() }
    private func anchorSlot(_ revision: UInt64) -> String { "pilot-journal-anchor-" + String(revision) }
    private func configurationSlot(_ slot: String) -> Bool { ["configuration", "lookup-reader"].contains(slot) }
    private func validOutcome(_ outcome: String) -> Bool { ["applied", "rejected", "unknown"].contains(outcome) }

    private func pristine() throws -> Bool {
        for slot in [Self.setupSlot, Self.enrolledSlot, Self.keySlot, Self.pinSlot,
                     Self.headSlot, Self.activeSlot, anchorSlot(0), "configuration", "lookup-reader", "receipt"] {
            if try optional(slot) != nil { return false }
        }
        return true
    }
    private func state() throws -> State {
        do { return try checkedState() }
        catch MacTrustError.missing { throw MacTrustError.unavailable }
    }
    private func checkedState() throws -> State {
        guard let enrollmentBytes = try optional(Self.enrolledSlot) else { throw MacTrustError.keyChanged }
        let enrollment = try decode(Enrollment.self, enrollmentBytes)
        let setupBytes = try readItem(Self.setupSlot)
        let setup = try decode(Setup.self, setupBytes)
        guard setup.version == 1, configurationSlot(setup.slot), setup.digest.count == 32,
              hash(setupBytes) == enrollment.setupHash else { throw MacTrustError.unavailable }
        guard let wrapped = try optional(Self.keySlot), let pin = try optional(Self.pinSlot),
              (1...32_768).contains(wrapped.count), pin.count == 65, pin.first == 4,
              hash(wrapped) == enrollment.wrappedHash, hash(pin) == enrollment.pinHash,
              (try? P256.Signing.PublicKey(x963Representation: pin)) != nil else { throw MacTrustError.keyChanged }
        let headBytes = try readItem(Self.headSlot), head = try decode(Head.self, headBytes)
        guard head.revision < UInt64.max, head.tip.count <= 100_000,
              try readItem(anchorSlot(0)) == enrollment.initialHeadHash,
              try readItem(anchorSlot(head.revision)) == hash(headBytes),
              try optional(anchorSlot(head.revision + 1)) == nil,
              head.configurations[setup.slot] == setup.digest,
              !head.configurations.isEmpty else { throw MacTrustError.unresolvedIntent }
        // Validate only protected metadata here. Lookup signing/verification must
        // NEVER fetch the writer-bearing configuration, even when it is enrolled.
        for (slot, digest) in head.configurations {
            guard configurationSlot(slot), digest.count == 32 else { throw MacTrustError.unavailable }
        }
        var tip = head.tip, history: [UUID: Result] = [:]
        while tip.count > 0 {
            guard let id = tip.id, history[id] == nil else { throw MacTrustError.unresolvedIntent }
            let intentBytes = try readItem(intentSlot(id)), resultBytes = try readItem(resultSlot(id))
            let intent = try decode(Intent.self, intentBytes), result = try decode(Result.self, resultBytes)
            guard intent.id == id, intent.digest.count == 32, intent.previous.count == tip.count - 1,
                  result.id == id, result.digest == intent.digest, result.intentHash == hash(intentBytes),
                  ["applied", "rejected"].contains(result.outcome),
                  hash(intentBytes + resultBytes) == tip.hash else { throw MacTrustError.unresolvedIntent }
            history[id] = result; tip = intent.previous
        }
        guard tip.id == nil, tip.hash == hash(setupBytes) else { throw MacTrustError.unresolvedIntent }
        let active = try optional(Self.activeSlot).map { try decode(Lease.self, $0) }
        if let active {
            guard ["intent", "setup"].contains(active.kind), active.digest.count == 32,
                  active.headHash.count == 32 else { throw MacTrustError.unresolvedIntent }
        }
        if let pending = head.pending {
            guard pending.kind == "intent", active == pending, history[pending.id] == nil else { throw MacTrustError.unresolvedIntent }
            let bytes = try readItem(intentSlot(pending.id)), intent = try decode(Intent.self, bytes)
            guard intent.id == pending.id, intent.digest == pending.digest, intent.previous == head.tip else { throw MacTrustError.unresolvedIntent }
            if let commitment = head.pendingResult {
                let resultBytes = try readItem(resultSlot(pending.id))
                let result = try decode(Result.self, resultBytes)
                guard hash(resultBytes) == commitment, result.id == pending.id, result.digest == pending.digest,
                      result.intentHash == hash(bytes), validOutcome(result.outcome) else { throw MacTrustError.unresolvedIntent }
            } else {
                guard try optional(resultSlot(pending.id)) == nil else { throw MacTrustError.unresolvedIntent }
            }
        } else {
            guard head.pendingResult == nil else { throw MacTrustError.unresolvedIntent }
        }
        return State(wrapped: wrapped, pin: pin, headBytes: headBytes, head: head, active: active, history: history)
    }

    /// Only under the create-only active lock. Anchor first: every crash gap blocks.
    private func advance(_ head: Head, after revision: UInt64,
                         beforeMutation: @MainActor () throws -> Void = {}) throws {
        guard head.revision == revision + 1 else { throw MacTrustError.unresolvedIntent }
        let bytes = try encode(head)
        try beforeMutation()
        try items.add(anchorSlot(head.revision), hash(bytes))
        try beforeMutation()
        try items.replace(Self.headSlot, bytes)
    }
    private func acquire(_ lease: Lease, beforeMutation: @MainActor () throws -> Void = {}) throws {
        let bytes = try encode(lease)
        // Keep guard errors outside store-error mapping. A guard may throw any
        // error; it must never be interpreted as permission to retry a mutation.
        try beforeMutation()
        do { try items.add(Self.activeSlot, bytes) }
        catch MacTrustError.replay { throw MacTrustError.unresolvedIntent }
    }

    public func store(slot: String, value: Data) throws {
        try store(slot: slot, value: value, validateProvisioning: {})
    }

    /// Internal synchronous, per-call helper seam; never a setup override or a
    /// migration grant. The dispatcher must independently admit the installation
    /// and bind this check to its current authenticated peer/session/generation.
    /// Revocation leaves existing markers/leases intact; no repair or rollback.
    func store(slot: String, value: Data,
               validateProvisioning: @MainActor () throws -> Void) throws {
        guard configurationSlot(slot) || slot == "receipt", (1...65_536).contains(value.count) else { throw MacTrustError.invalidInput }
        if slot == "receipt" {
            _ = try state() // A receipt cannot onboard or repair the authority.
            try validateProvisioning()
            do { try items.replace(slot, value) }
            catch MacTrustError.missing {
                try validateProvisioning()
                try items.add(slot, value)
            }
            try validateProvisioning()
            return
        }
        if try optional(Self.enrolledSlot) == nil {
            guard try pristine() else { throw MacTrustError.keyChanged }
            let setup = Setup(version: 1, nonce: UUID(), slot: slot, digest: hash(value))
            let setupBytes = try encode(setup)
            // This marker survives failures before either key or pin is stored.
            try validateProvisioning()
            do { try items.add(Self.setupSlot, setupBytes) }
            catch MacTrustError.replay { throw MacTrustError.alreadyProvisioned }
            try validateProvisioning()
            let key = try keys.enroll()
            // Enrollment may return after external session/installer state has
            // changed. Check before inspecting or persisting any returned key.
            try validateProvisioning()
            guard (1...32_768).contains(key.wrapped.count), key.publicKey.count == 65,
                  (try? P256.Signing.PublicKey(x963Representation: key.publicKey)) != nil else { throw MacTrustError.keyChanged }
            try validateProvisioning()
            try items.add(Self.keySlot, key.wrapped)
            try validateProvisioning()
            try items.add(Self.pinSlot, key.publicKey)
            try validateProvisioning()
            try items.add(slot, value)
            let head = Head(revision: 0, tip: Tip(count: 0, id: nil, hash: hash(setupBytes)), configurations: [slot: hash(value)])
            let headBytes = try encode(head)
            try validateProvisioning()
            try items.add(anchorSlot(0), hash(headBytes))
            try validateProvisioning()
            try items.add(Self.headSlot, headBytes)
            let enrolledBytes = try encode(Enrollment(setupHash: hash(setupBytes), wrappedHash: hash(key.wrapped),
                                                     pinHash: hash(key.publicKey), initialHeadHash: hash(headBytes)))
            try validateProvisioning()
            try items.add(Self.enrolledSlot, enrolledBytes)
            try validateProvisioning()
            return
        }
        let before = try state()
        guard before.head.configurations[slot] == nil else { throw MacTrustError.alreadyProvisioned }
        guard before.active == nil, before.head.pending == nil else { throw MacTrustError.unresolvedIntent }
        let lease = Lease(kind: "setup", id: UUID(), digest: hash(value), headHash: hash(before.headBytes))
        try acquire(lease, beforeMutation: validateProvisioning)
        let locked = try state()
        guard locked.headBytes == before.headBytes, locked.active == lease else { throw MacTrustError.unresolvedIntent }
        try validateProvisioning()
        try items.add(slot, value)
        var head = before.head; head.revision += 1; head.configurations[slot] = hash(value)
        try advance(head, after: before.head.revision, beforeMutation: validateProvisioning)
        try validateProvisioning()
        try items.delete(Self.activeSlot)
        try validateProvisioning()
    }

    private func credential(_ slot: String, in state: State) throws -> Data {
        guard let digest = state.head.configurations[slot], let bytes = try optional(slot),
              hash(bytes) == digest else { throw MacTrustError.unavailable }
        return bytes
    }
    public func load(slot: String) throws -> Data {
        guard configurationSlot(slot) || slot == "receipt" else { throw MacTrustError.invalidInput }
        savedSetupReadFailure = nil
        observingSavedSetupRead = slot == "configuration"
        defer { observingSavedSetupRead = false }
        // Only the writer's configured() check can report a wholly pristine store.
        // In particular a lookup request must not probe configuration for absence.
        if slot == "configuration" {
            do {
                if try pristine() { throw MacTrustError.missing }
            } catch {
                if savedSetupReadFailure == nil, (error as? MacTrustError) != .missing {
                    savedSetupReadFailure = .authority
                }
                throw error
            }
        }
        do {
            let state = try state()
            if configurationSlot(slot) { return try credential(slot, in: state) }
            return try readItem(slot)
        } catch {
            if observingSavedSetupRead, savedSetupReadFailure == nil { savedSetupReadFailure = .authority }
            throw error
        }
    }
    public func sign(message: Data, reason: String) async throws -> Data {
        guard (1...1_048_576).contains(message.count), (1...180).contains(reason.utf8.count),
              reason.unicodeScalars.allSatisfy({ !CharacterSet.controlCharacters.contains($0) }) else { throw MacTrustError.invalidInput }
        let state = try state()
        let signature = try keys.sign(wrapped: state.wrapped, publicKey: state.pin, message: message, reason: reason)
        try verify(message: message, signature: signature)
        return signature
    }
    public func verify(message: Data, signature: Data) throws {
        guard (1...1_048_576).contains(message.count), signature.count == 64 else { throw MacTrustError.invalidInput }
        let state = try state()
        do {
            let key = try P256.Signing.PublicKey(x963Representation: state.pin)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: signature)
            guard key.isValidSignature(signature, for: message) else { throw MacTrustError.signatureFailed }
        } catch { throw MacTrustError.signatureFailed }
    }

    public func reserveIntent(id: UUID, digest: Data) throws {
        guard digest.count == 32 else { throw MacTrustError.invalidInput }
        let before = try state()
        _ = try credential("configuration", in: before)
        guard before.active == nil, before.head.pending == nil else { throw MacTrustError.unresolvedIntent }
        guard before.head.tip.count < 100_000 else { throw MacTrustError.unavailable }
        guard before.history[id] == nil, try optional(intentSlot(id)) == nil,
              try optional(resultSlot(id)) == nil else { throw MacTrustError.replay }
        let lease = Lease(kind: "intent", id: id, digest: digest, headHash: hash(before.headBytes))
        try acquire(lease)
        // Recheck AFTER acquiring: a different process may have advanced between reads.
        let locked = try state()
        guard locked.headBytes == before.headBytes, locked.active == lease else { throw MacTrustError.unresolvedIntent }
        try items.add(intentSlot(id), encode(Intent(id: id, digest: digest, previous: before.head.tip)))
        var head = before.head; head.revision += 1; head.pending = lease
        try advance(head, after: before.head.revision)
    }
    public func finishIntent(id: UUID, outcome: String) throws {
        guard validOutcome(outcome) else { throw MacTrustError.invalidInput }
        let state = try state()
        _ = try credential("configuration", in: state)
        guard let lease = state.active, lease.kind == "intent", lease.id == id,
              state.head.pending == lease, state.head.pendingResult == nil else { throw MacTrustError.replay }
        let bytes = try readItem(intentSlot(id))
        let result = try encode(Result(id: id, digest: lease.digest, intentHash: hash(bytes), outcome: outcome))
        // Commit the result hash BEFORE adding the immutable result. A crash or
        // missing result then blocks, rather than letting unknown become applied.
        var committed = state.head; committed.revision += 1; committed.pendingResult = hash(result)
        try advance(committed, after: state.head.revision)
        try items.add(resultSlot(id), result)
        if outcome == "unknown" { return }
        var head = committed; head.revision += 1; head.pending = nil; head.pendingResult = nil
        head.tip = Tip(count: head.tip.count + 1, id: id, hash: hash(bytes + result))
        try advance(head, after: committed.revision)
        // Never delete a pending/unknown lock, even during restart or reconciliation.
        try items.delete(Self.activeSlot)
    }
    public func assertNoUnresolvedIntents() throws {
        if try pristine() { return } // Read-only, permits explicit first store; no journal creation.
        let state = try state()
        guard state.active == nil, state.head.pending == nil else { throw MacTrustError.unresolvedIntent }
    }
    public func unresolvedID() throws -> UUID? {
        if try pristine() { return nil }
        let state = try state()
        guard state.active?.kind != "setup" else { throw MacTrustError.unresolvedIntent }
        return state.active?.id
    }
    public func unresolvedDigest() throws -> Data? {
        if try pristine() { return nil }
        let state = try state()
        guard state.active?.kind != "setup" else { throw MacTrustError.unresolvedIntent }
        return state.active?.digest
    }
    public func hasApplied(id: UUID, digest: Data) throws -> Bool {
        guard digest.count == 32 else { throw MacTrustError.invalidInput }
        let state = try state()
        _ = try credential("configuration", in: state)
        if let result = state.history[id] {
            guard result.digest == digest else { throw MacTrustError.replay }
            return result.outcome == "applied"
        }
        if let bytes = try optional(intentSlot(id)) {
            let intent = try decode(Intent.self, bytes)
            guard intent.id == id, intent.digest == digest else { throw MacTrustError.replay }
        }
        return false
    }
}
