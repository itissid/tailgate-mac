import CryptoKit
import Foundation
import Security
import Testing
@testable import TailgateLive

// Fake-only tests. Never construct PilotItems/LocalInstall, generate a key,
// invoke private-key signing, query hardware, access credentials or use a network.
private enum PilotPublicVector {
    static func hex(_ text: String) -> Data {
        let chars = Array(text)
        return Data(stride(from: 0, to: chars.count, by: 2).map { UInt8(String(chars[$0...$0 + 1]), radix: 16)! })
    }
    // Public test vector from Experiments/LocalEnclave (not a generated key).
    static let pin = hex("04" +
        "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
        "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
    static let signature = hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
        "bdc381552474dc33f2ff16493b2017d3ebb5808472c64f83447adf472ed91064")
    static let message = Data(("TAILGATE / LOCAL ENCLAVE ACCEPTANCE / v1\n" +
        "DUMMY ONLY; NEVER AUTHORIZE PRODUCTION\noperation=sign-fixed-challenge\n").utf8)
    static let digest = Data(repeating: 7, count: 32)
}

@MainActor private final class PilotMemoryItems: PilotAuthorityStorage, PilotStoreDiagnosticProviding {
    var values: [String: Data] = [:]
    var reads: [String] = []
    var writes: [String] = []
    var writeCount = 0
    var failAt: Int?
    var failAfterMutation = false
    var beforeAdd: ((String) throws -> Void)?
    var savedSetupStoreDiagnostic = PilotStoreDiagnostic()
    var readFailure: Error?
    func get(_ slot: String) throws -> Data {
        reads.append(slot)
        if let readFailure { throw readFailure }
        guard let value = values[slot] else { throw MacTrustError.missing }
        return value
    }
    private func mutate(_ operation: String, _ body: () throws -> Void) throws {
        writeCount += 1; writes.append(operation)
        if failAt == writeCount, !failAfterMutation { throw MacTrustError.unavailable }
        try body()
        if failAt == writeCount, failAfterMutation { throw MacTrustError.unavailable }
    }
    func add(_ slot: String, _ value: Data) throws {
        if let action = beforeAdd { beforeAdd = nil; try action(slot) }
        try mutate("add:" + slot) {
            guard values[slot] == nil else { throw MacTrustError.replay }; values[slot] = value
        }
    }
    func replace(_ slot: String, _ value: Data) throws {
        try mutate("replace:" + slot) {
            guard values[slot] != nil else { throw MacTrustError.missing }; values[slot] = value
        }
    }
    func delete(_ slot: String) throws {
        try mutate("delete:" + slot) {
            guard values.removeValue(forKey: slot) != nil else { throw MacTrustError.missing }
        }
    }
}

@MainActor private final class PilotVectorKeys: PilotAuthorityKeys {
    var enrollments = 0
    var signatures = 0
    var failEnrollment = false
    func enroll() throws -> (wrapped: Data, publicKey: Data) {
        enrollments += 1
        if failEnrollment { throw MacTrustError.unavailable }
        return (Data("synthetic-not-an-enclave-key".utf8), PilotPublicVector.pin)
    }
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data {
        signatures += 1
        return PilotPublicVector.signature // Fixed PUBLIC bytes; no signing operation.
    }
}

@MainActor struct PilotAuthorityTests {
    private let active = "pilot-intent-active-v1"
    private let head = "pilot-journal-head-v1"
    private func intent(_ id: UUID) -> String { "pilot-intent-" + id.uuidString.lowercased() }
    private func result(_ id: UUID) -> String { "pilot-result-" + id.uuidString.lowercased() }
    private func enrolled() throws -> (PilotAuthority, PilotMemoryItems, PilotVectorKeys) {
        let items = PilotMemoryItems(), keys = PilotVectorKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        try authority.store(slot: "configuration", value: Data("synthetic-writer-configuration".utf8))
        return (authority, items, keys)
    }

    @Test func savedSetupAfterUpdateReadDenialReportsOnlyClosedMetadataWithoutChangingReads() throws {
        let (_, items, keys) = try enrolled()
        let oldValues = items.values, oldWrites = items.writes, oldEnrollments = keys.enrollments
        let updatedAuthority = PilotAuthority(items: items, keys: keys)
        items.reads = []
        items.savedSetupStoreDiagnostic.begin(.persistedACL)
        items.savedSetupStoreDiagnostic.note(.applicationMismatch)
        items.readFailure = MacTrustError.unavailable
        #expect(throws: MacTrustError.unavailable) { try updatedAuthority.load(slot: "configuration") }
        let diagnostic = try #require(updatedAuthority.savedSetupReadFailure)
        #expect(diagnostic == .store(items.savedSetupStoreDiagnostic))
        #expect(diagnostic.localizedDescription.contains("persisted-acl:unconfirmed:application-mismatch"))
        #expect(diagnostic.localizedDescription.contains("stored application authorization did not match"))
        #expect(!diagnostic.localizedDescription.contains("configuration"))
        #expect(!diagnostic.localizedDescription.contains("pilot-setup"))
        #expect(!diagnostic.localizedDescription.contains("synthetic-writer"))
        #expect(items.reads.count == 1 && items.values == oldValues && items.writes == oldWrites)
        #expect(keys.enrollments == oldEnrollments && keys.signatures == 0)
        items.reads = []
        let controller = LiveController(trust: updatedAuthority, makeAPI: { _ in
            Issue.record("Saved setup check must not construct an API")
            throw MacTrustError.unavailable
        }, clock: { .now })
        #expect(throws: diagnostic) { try controller.configured() }
        #expect(items.reads.count == 1 && items.values == oldValues && items.writes == oldWrites)
        items.readFailure = nil
        #expect(try updatedAuthority.load(slot: "configuration") == Data("synthetic-writer-configuration".utf8))
        #expect(updatedAuthority.savedSetupReadFailure == nil)
        #expect(items.values == oldValues && items.writes == oldWrites)
    }

    @Test func savedSetupDenialStatusIsAllowlistedAndUnderlyingErrorsNeverEscape() throws {
        struct PrivateFailure: Error, CustomStringConvertible {
            var description: String { "private-sentinel-must-not-escape" }
        }
        let items = PilotMemoryItems(), keys = PilotVectorKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        for code in [errSecAuthFailed, errSecInteractionNotAllowed, OSStatus(-987654)] {
            items.reads = []
            items.savedSetupStoreDiagnostic.begin(.itemRead)
            try? items.savedSetupStoreDiagnostic.check(code)
            items.readFailure = PrivateFailure()
            #expect(throws: PrivateFailure.self) { try authority.load(slot: "configuration") }
            let diagnostic = try #require(authority.savedSetupReadFailure)
            #expect(diagnostic.category == .storeRead)
            #expect(diagnostic.localizedDescription.contains(code == -987654 ? "item-read:other" : "item-read:\(code)"))
            #expect(!diagnostic.localizedDescription.contains("-987654"))
            #expect(diagnostic.localizedDescription.contains("access was denied") == (code != -987654))
            #expect(!String(reflecting: diagnostic).contains("private-sentinel"))
            #expect(items.reads.count == 1 && items.writes.isEmpty)
        }
        #expect(keys.enrollments == 0 && keys.signatures == 0)
    }

    @Test func incompleteOrCorruptAuthorityNeverReportsSetupMissingOrStoresAnErrorPayload() throws {
        for mode in 0...3 {
            let (_, items, keys) = try enrolled()
            switch mode {
            case 0: items.values.removeValue(forKey: "pilot-enrolled-v1")
            case 1: items.values[head] = Data("fixture-bad-head".utf8)
            case 2: items.values["pilot-journal-anchor-0"] = Data([0])
            default: items.values["configuration"] = Data("fixture-mutated-value".utf8)
            }
            let oldValues = items.values, oldWrites = items.writes
            let authority = PilotAuthority(items: items, keys: keys)
            do { _ = try authority.load(slot: "configuration"); Issue.record("Corruption unexpectedly accepted") }
            catch { #expect((error as? MacTrustError) != .missing) }
            #expect(authority.savedSetupReadFailure == .authority)
            #expect(items.values == oldValues && items.writes == oldWrites)
            #expect(keys.enrollments == 1 && keys.signatures == 0)
        }
        let items = PilotMemoryItems(), keys = PilotVectorKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        #expect(throws: MacTrustError.missing) { try authority.load(slot: "configuration") }
        #expect(authority.savedSetupReadFailure == nil)
        #expect(items.writes.isEmpty && keys.enrollments == 0)
    }

    @Test func pristineReadsDoNotEnrollAndApprovalCannotCreateState() async throws {
        let items = PilotMemoryItems(), keys = PilotVectorKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        try authority.assertNoUnresolvedIntents()
        #expect(throws: MacTrustError.missing) { try authority.load(slot: "configuration") }
        #expect(try authority.unresolvedID() == nil)
        await #expect(throws: MacTrustError.keyChanged) {
            try await authority.sign(message: PilotPublicVector.message, reason: "Dummy approval")
        }
        #expect(throws: MacTrustError.keyChanged) {
            try authority.reserveIntent(id: UUID(), digest: PilotPublicVector.digest)
        }
        #expect(throws: MacTrustError.keyChanged) { try authority.store(slot: "receipt", value: Data([1])) }
        #expect(items.values.isEmpty && items.writes.isEmpty)
        #expect(keys.enrollments == 0 && keys.signatures == 0)
        // Explicit create-only onboarding is the sole creation path.
        try authority.store(slot: "configuration", value: Data([1]))
        #expect(keys.enrollments == 1)
        try authority.assertNoUnresolvedIntents()
    }

    @Test func configurationAndReaderAreCreateOnlyButReceiptIsMutable() throws {
        let (authority, items, keys) = try enrolled()
        #expect(throws: MacTrustError.alreadyProvisioned) { try authority.store(slot: "configuration", value: Data([2])) }
        try authority.store(slot: "lookup-reader", value: Data("synthetic-reader".utf8))
        #expect(throws: MacTrustError.alreadyProvisioned) { try authority.store(slot: "lookup-reader", value: Data([3])) }
        #expect(try authority.load(slot: "lookup-reader") == Data("synthetic-reader".utf8))
        try authority.store(slot: "receipt", value: Data([4]))
        try authority.store(slot: "receipt", value: Data([5]))
        #expect(try authority.load(slot: "receipt") == Data([5]))
        #expect(keys.enrollments == 1)
        let restarted = PilotAuthority(items: items, keys: keys)
        try restarted.assertNoUnresolvedIntents()
        #expect(try restarted.load(slot: "configuration") == Data("synthetic-writer-configuration".utf8))
        #expect(throws: MacTrustError.invalidInput) { try authority.load(slot: "pilot-wrapped-key-v1") }
        #expect(throws: MacTrustError.invalidInput) { try authority.store(slot: "other", value: Data([1])) }
        #expect(throws: MacTrustError.invalidInput) { try authority.store(slot: "configuration", value: Data()) }
    }

    @Test func lookupNeverReadsWriterEvenWhenWriterIsDamaged() async throws {
        let (authority, items, keys) = try enrolled()
        try authority.store(slot: "lookup-reader", value: Data("synthetic-reader".utf8))
        // Lookup must work with a damaged writer item without ever fetching it.
        items.values["configuration"] = Data("damaged".utf8)
        items.reads = []
        #expect(try authority.load(slot: "lookup-reader") == Data("synthetic-reader".utf8))
        let signature = try await authority.sign(message: PilotPublicVector.message, reason: "Dummy disclosure")
        try authority.verify(message: PilotPublicVector.message, signature: signature)
        #expect(!items.reads.contains("configuration"))
        #expect(keys.signatures == 1)
        #expect(throws: MacTrustError.unavailable) { try authority.load(slot: "configuration") }
        #expect(throws: MacTrustError.unavailable) { try authority.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
        items.values.removeValue(forKey: "configuration")
        items.reads = []
        try authority.verify(message: PilotPublicVector.message, signature: signature)
        #expect(!items.reads.contains("configuration"))
        #expect(throws: MacTrustError.unavailable) { try authority.load(slot: "configuration") }
        #expect(throws: MacTrustError.unavailable) { try authority.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
        #expect(throws: MacTrustError.alreadyProvisioned) { try authority.store(slot: "configuration", value: Data([1])) }
        #expect(keys.enrollments == 1)
        let emptyItems = PilotMemoryItems()
        let pristine = PilotAuthority(items: emptyItems, keys: PilotVectorKeys())
        #expect(throws: MacTrustError.keyChanged) { try pristine.load(slot: "lookup-reader") }
        #expect(!emptyItems.reads.contains("configuration"))
    }

    @Test func publicVectorVerifiesOnlyExactMessageAndPin() async throws {
        let (authority, items, _) = try enrolled()
        try authority.verify(message: PilotPublicVector.message, signature: PilotPublicVector.signature)
        #expect(throws: MacTrustError.signatureFailed) {
            try authority.verify(message: PilotPublicVector.message + Data([0]), signature: PilotPublicVector.signature)
        }
        var corrupted = PilotPublicVector.signature; corrupted[0] ^= 1
        #expect(throws: MacTrustError.signatureFailed) { try authority.verify(message: PilotPublicVector.message, signature: corrupted) }
        #expect(throws: MacTrustError.invalidInput) { try authority.verify(message: Data(), signature: PilotPublicVector.signature) }
        #expect(throws: MacTrustError.invalidInput) { try authority.verify(message: PilotPublicVector.message, signature: Data([1])) }
        await #expect(throws: MacTrustError.invalidInput) { try await authority.sign(message: PilotPublicVector.message, reason: "bad\nreason") }
        items.values["pilot-public-pin-v1"] = Data(repeating: 0, count: 65)
        #expect(throws: MacTrustError.keyChanged) { try authority.verify(message: PilotPublicVector.message, signature: PilotPublicVector.signature) }
    }

    @Test(arguments: ["applied", "rejected", "unknown"])
    func immutableOutcomesAndReplayAcrossInstances(_ outcome: String) throws {
        let (authority, items, keys) = try enrolled(), id = UUID(), digest = PilotPublicVector.digest
        try authority.reserveIntent(id: id, digest: digest)
        let restarted = PilotAuthority(items: items, keys: keys)
        #expect(try restarted.unresolvedID() == id)
        #expect(try restarted.unresolvedDigest() == digest)
        #expect(throws: MacTrustError.unresolvedIntent) { try restarted.reserveIntent(id: UUID(), digest: digest) }
        #expect(throws: MacTrustError.replay) { try restarted.finishIntent(id: UUID(), outcome: outcome) }
        try restarted.finishIntent(id: id, outcome: outcome)
        #expect(try authority.hasApplied(id: id, digest: digest) == (outcome == "applied"))
        #expect(throws: MacTrustError.replay) { try authority.hasApplied(id: id, digest: Data(repeating: 8, count: 32)) }
        #expect(throws: MacTrustError.replay) { try authority.finishIntent(id: id, outcome: "applied") }
        if outcome == "unknown" {
            #expect(throws: MacTrustError.unresolvedIntent) { try authority.assertNoUnresolvedIntents() }
            #expect(items.values[active] != nil)
            #expect(throws: MacTrustError.unresolvedIntent) { try authority.reserveIntent(id: id, digest: digest) }
            #expect(!items.writes.contains("delete:" + active))
        } else {
            try authority.assertNoUnresolvedIntents()
            #expect(try authority.unresolvedID() == nil)
            #expect(throws: MacTrustError.replay) { try authority.reserveIntent(id: id, digest: digest) }
            // The replaceable receipt cannot fabricate another applied history.
            try authority.store(slot: "receipt", value: Data([1]))
            #expect(try !authority.hasApplied(id: UUID(), digest: digest))
            try authority.reserveIntent(id: UUID(), digest: digest)
        }
    }

    @Test func multipleHistoryEntriesDetectDeletedOldHistoryAndHeadRollback() throws {
        let (authority, items, _) = try enrolled(), first = UUID(), second = UUID()
        let initialHead = items.values[head]
        try authority.reserveIntent(id: first, digest: PilotPublicVector.digest)
        try authority.finishIntent(id: first, outcome: "applied")
        let firstHead = items.values[head]
        try authority.reserveIntent(id: second, digest: PilotPublicVector.digest)
        try authority.finishIntent(id: second, outcome: "rejected")
        let currentHead = items.values[head]
        #expect(try authority.hasApplied(id: first, digest: PilotPublicVector.digest))
        items.values[head] = firstHead
        #expect(throws: MacTrustError.unresolvedIntent) { try authority.assertNoUnresolvedIntents() }
        items.values[head] = initialHead
        #expect(throws: MacTrustError.unresolvedIntent) { try authority.assertNoUnresolvedIntents() }
        items.values[head] = currentHead
        let old = items.values.removeValue(forKey: intent(first))
        #expect(throws: MacTrustError.unavailable) { try authority.assertNoUnresolvedIntents() }
        #expect(throws: MacTrustError.unavailable) { try authority.hasApplied(id: first, digest: PilotPublicVector.digest) }
        items.values[intent(first)] = old
        items.values.removeValue(forKey: result(first))
        #expect(throws: MacTrustError.unavailable) { try authority.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
    }

    @Test func missingActiveOrUnknownResultIsNotAnUnlock() throws {
        let (authority, items, _) = try enrolled(), id = UUID()
        try authority.reserveIntent(id: id, digest: PilotPublicVector.digest)
        let lock = items.values.removeValue(forKey: active)
        #expect(throws: MacTrustError.unresolvedIntent) { try authority.assertNoUnresolvedIntents() }
        #expect(throws: MacTrustError.unresolvedIntent) { try authority.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
        items.values[active] = lock
        try authority.finishIntent(id: id, outcome: "unknown")
        items.values.removeValue(forKey: result(id))
        #expect(throws: MacTrustError.unavailable) { try authority.finishIntent(id: id, outcome: "applied") }
        #expect(throws: MacTrustError.unavailable) { try authority.assertNoUnresolvedIntents() }
        #expect(items.values[active] == lock)
    }

    @Test(arguments: [["pilot-wrapped-key-v1"], ["pilot-public-pin-v1"],
                      ["pilot-wrapped-key-v1", "pilot-public-pin-v1"], ["pilot-enrolled-v1"],
                      ["pilot-journal-head-v1"], ["pilot-setup-v1"]])
    func missingProtectedSetupNeverReenrolls(_ removed: [String]) async throws {
        let (authority, items, keys) = try enrolled()
        for slot in removed { items.values.removeValue(forKey: slot) }
        let snapshot = items.values
        #expect(throws: (any Error).self) { try authority.load(slot: "configuration") }
        #expect(throws: (any Error).self) { try authority.store(slot: "configuration", value: Data([9])) }
        await #expect(throws: (any Error).self) { try await authority.sign(message: PilotPublicVector.message, reason: "Dummy") }
        #expect(items.values == snapshot)
        #expect(keys.enrollments == 1 && keys.signatures == 0)
    }

    @Test func failedKeyCreationIsAnchoredAndCannotBeRetried() throws {
        let items = PilotMemoryItems(), keys = PilotVectorKeys()
        keys.failEnrollment = true
        let authority = PilotAuthority(items: items, keys: keys)
        #expect(throws: MacTrustError.unavailable) { try authority.store(slot: "configuration", value: Data([1])) }
        keys.failEnrollment = false
        #expect(throws: MacTrustError.keyChanged) { try authority.store(slot: "configuration", value: Data([1])) }
        #expect(throws: MacTrustError.keyChanged) { try authority.assertNoUnresolvedIntents() }
        #expect(keys.enrollments == 1)
    }

    @Test(arguments: [false, true])
    func everyOnboardingCrashGapIsClosed(_ afterMutation: Bool) throws {
        // Seven durable mutations: marker, wrapped key, pin, credential, initial
        // journal anchor, head, enrollment. Count from a successful fake setup.
        let (_, baseline, _) = try enrolled()
        for point in 1...baseline.writeCount {
            let items = PilotMemoryItems(), keys = PilotVectorKeys()
            items.failAt = point; items.failAfterMutation = afterMutation
            let authority = PilotAuthority(items: items, keys: keys)
            #expect(throws: (any Error).self) { try authority.store(slot: "configuration", value: Data([1])) }
            items.failAt = nil
            let restarted = PilotAuthority(items: items, keys: keys)
            if items.values.isEmpty {
                // Failure before the first protected mutation is truly pristine.
                try restarted.assertNoUnresolvedIntents()
                #expect(keys.enrollments == 0)
            } else if items.values["pilot-enrolled-v1"] != nil {
                // Durable final add with an uncertain return: enrolled, not reset.
                try restarted.assertNoUnresolvedIntents()
                #expect(throws: MacTrustError.alreadyProvisioned) { try restarted.store(slot: "configuration", value: Data([1])) }
            } else {
                #expect(throws: (any Error).self) { try restarted.assertNoUnresolvedIntents() }
                #expect(throws: (any Error).self) { try restarted.store(slot: "configuration", value: Data([1])) }
            }
        }
    }

    @Test(arguments: [false, true])
    func everyReservationCrashGapRetainsExclusion(_ afterMutation: Bool) throws {
        for point in 1...4 { // active, intent, next anchor, head
            let (authority, items, keys) = try enrolled(), id = UUID()
            items.failAt = items.writeCount + point; items.failAfterMutation = afterMutation
            #expect(throws: (any Error).self) { try authority.reserveIntent(id: id, digest: PilotPublicVector.digest) }
            items.failAt = nil
            let restarted = PilotAuthority(items: items, keys: keys)
            if point == 1 && !afterMutation {
                try restarted.assertNoUnresolvedIntents() // no reservation was made
            } else {
                #expect(items.values[active] != nil)
                #expect(throws: (any Error).self) { try restarted.assertNoUnresolvedIntents() }
                #expect(throws: (any Error).self) { try restarted.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
            }
            #expect(!items.writes.contains("delete:" + active))
        }
    }

    @Test(arguments: [false, true])
    func everyFinishCrashGapIsBlockedOrDurablyDefinite(_ afterMutation: Bool) throws {
        for point in 1...6 { // result anchor/head, result, completed anchor/head, delete
            let (authority, items, keys) = try enrolled(), id = UUID()
            try authority.reserveIntent(id: id, digest: PilotPublicVector.digest)
            items.failAt = items.writeCount + point; items.failAfterMutation = afterMutation
            #expect(throws: (any Error).self) { try authority.finishIntent(id: id, outcome: "applied") }
            items.failAt = nil
            let restarted = PilotAuthority(items: items, keys: keys)
            if point == 6 && afterMutation {
                try restarted.assertNoUnresolvedIntents()
                #expect(try restarted.hasApplied(id: id, digest: PilotPublicVector.digest))
                #expect(throws: MacTrustError.replay) { try restarted.reserveIntent(id: id, digest: PilotPublicVector.digest) }
            } else {
                #expect(items.values[active] != nil)
                #expect(throws: (any Error).self) { try restarted.assertNoUnresolvedIntents() }
                #expect(throws: (any Error).self) { try restarted.reserveIntent(id: UUID(), digest: PilotPublicVector.digest) }
            }
        }
    }

    @Test func racingSameIdentifierOnlyOneReservationSucceeds() throws {
        let (first, items, keys) = try enrolled(), id = UUID()
        let second = PilotAuthority(items: items, keys: keys)
        items.beforeAdd = { slot in
            #expect(slot == active)
            try second.reserveIntent(id: id, digest: PilotPublicVector.digest)
        }
        #expect(throws: MacTrustError.unresolvedIntent) { try first.reserveIntent(id: id, digest: PilotPublicVector.digest) }
        #expect(try second.unresolvedID() == id)
        try second.finishIntent(id: id, outcome: "applied")
        #expect(throws: MacTrustError.replay) { try first.reserveIntent(id: id, digest: PilotPublicVector.digest) }
    }

    @Test func headIsRecheckedAfterConcurrentDefiniteCompletion() throws {
        let (first, items, keys) = try enrolled(), id = UUID()
        let second = PilotAuthority(items: items, keys: keys)
        items.beforeAdd = { _ in
            try second.reserveIntent(id: UUID(), digest: PilotPublicVector.digest)
            try second.finishIntent(id: try #require(try second.unresolvedID()), outcome: "rejected")
        }
        #expect(throws: MacTrustError.unresolvedIntent) { try first.reserveIntent(id: id, digest: PilotPublicVector.digest) }
        #expect(items.values[active] != nil)
        #expect(items.values[intent(id)] == nil)
        #expect(throws: MacTrustError.unresolvedIntent) { try second.assertNoUnresolvedIntents() }
    }

    @Test func completeProtectedRollbackIsAnExplicitUnsupportedThreat() throws {
        let (authority, items, _) = try enrolled(), snapshot = items.values, id = UUID()
        try authority.reserveIntent(id: id, digest: PilotPublicVector.digest)
        try authority.finishIntent(id: id, outcome: "applied")
        // Deliberately demonstrate the boundary, not a claimed rollback defense.
        // An independently retained/nonrollbackable anchor would be required.
        items.values = snapshot
        try authority.assertNoUnresolvedIntents()
        #expect(try !authority.hasApplied(id: id, digest: PilotPublicVector.digest))
    }
}
