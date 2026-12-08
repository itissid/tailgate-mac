import CryptoKit
import Foundation
import Testing
@testable import TailgateLive

// Synthetic storage, public-vector keys and admission only. Never constructs
// PilotItems, accesses a Keychain, contacts HTTP, signs or invokes biometrics.
private enum EnrollmentStop: Error { case denied, stale }

@MainActor private final class EnrollmentAdmission: ReviewedAuthorityWriteAdmission {
    var allowed = true
    var checks = 0
    var onCheck: (() -> Void)?
    func validate() throws {
        checks += 1
        guard allowed else { throw EnrollmentStop.denied }
        onCheck?()
    }
}

@MainActor private final class EnrollmentItems: PilotAuthorityStorage {
    var values: [String: Data] = [:]
    var mutations: [String] = []
    var afterMutation: (() -> Void)?
    func get(_ slot: String) throws -> Data {
        guard let value = values[slot] else { throw MacTrustError.missing }
        return value
    }
    func add(_ slot: String, _ value: Data) throws {
        guard values[slot] == nil else { throw MacTrustError.replay }
        values[slot] = value; mutations.append("add:" + slot); afterMutation?()
    }
    func replace(_ slot: String, _ value: Data) throws {
        guard values[slot] != nil else { throw MacTrustError.missing }
        values[slot] = value; mutations.append("replace:" + slot); afterMutation?()
    }
    func delete(_ slot: String) throws {
        guard values.removeValue(forKey: slot) != nil else { throw MacTrustError.missing }
        mutations.append("delete:" + slot); afterMutation?()
    }
}

@MainActor private final class EnrollmentKeys: PilotAuthorityKeys {
    var count = 0
    var afterEnroll: (() -> Void)?
    var afterSign: (() -> Void)?
    var invalid = false
    func enroll() throws -> (wrapped: Data, publicKey: Data) {
        count += 1; afterEnroll?()
        let hex = "04" + "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        let chars = Array(hex)
        let pin = Data(stride(from: 0, to: chars.count, by: 2).map { UInt8(String(chars[$0...$0 + 1]), radix: 16)! })
        return (Data("dummy-wrapped-key".utf8), invalid ? Data() : pin)
    }
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data {
        afterSign?()
        return Data(repeating: 0, count: 64) // Never valid; only guard test consumes it.
    }
}

@MainActor struct ReviewedAuthorityEnrollmentTests {
    private var setup: HelperSetupPayload {
        .init(tailnet: "example.test", proposalLabel: "pilot", sourceTag: "tag:client",
            readClientID: "dummy-reader", readSecret: "dummy-reader-secret",
            writeClientID: "dummy-writer", writeSecret: "dummy-writer-secret")
    }
    private func make(_ admission: EnrollmentAdmission, _ items: EnrollmentItems, _ keys: EnrollmentKeys,
                      validateSession: @escaping @MainActor () throws -> Void = {}) -> ReviewedAuthorityEnrollment {
        ReviewedAuthorityEnrollment(admission: admission, validateSession: validateSession, makeAuthority: { lifetime in
            PilotAuthority(items: ReviewedAuthorityStorage(base: items, lifetime: lifetime),
                keys: ReviewedAuthorityKeys(base: keys, lifetime: lifetime))
        })
    }

    @Test func constructionIsInertAndExplicitEnrollmentUsesControllerConfiguration() throws {
        let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
        let enrollment = make(admission, items, keys)
        #expect(items.values.isEmpty && keys.count == 0 && admission.checks == 0)
        #expect(enrollment.ready == nil)
        let authority = try enrollment.enroll { setup }
        #expect(enrollment.ready === authority && keys.count == 1)
        let bytes = try authority.load(slot: "configuration")
        let json = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: String])
        #expect(Set(json.keys) == ["tailnet", "vm", "source", "readID", "readSecret", "writeID", "writeSecret"])
        let controller = LiveController(trust: authority, makeAPI: { _ in
            Issue.record("Enrollment/configured must not acquire tokens or contact HTTP")
            throw EnrollmentStop.denied
        }, clock: { .now })
        #expect(try controller.configured())
        #expect(throws: HelperXPCFailure.rejected) { try enrollment.enroll { setup } }
        #expect(keys.count == 1)
        enrollment.close()
        #expect(enrollment.ready == nil)
        #expect(throws: HelperXPCFailure.staleGeneration) { _ = try authority.load(slot: "configuration") }
        #expect(throws: HelperXPCFailure.staleGeneration) { try authority.reserveIntent(id: UUID(), digest: Data(repeating: 1, count: 32)) }
    }

    @Test func deniedAdmissionPrecedesSetupReadAndProductionSnapshotResolution() {
        let admission = EnrollmentAdmission()
        admission.allowed = false
        var loads = 0
        let enrollment = ReviewedAuthorityEnrollment(admission: admission, source: {
            Issue.record("Denied admission must precede production snapshot resolution")
            throw EnrollmentStop.stale
        }, validateSession: {})
        #expect(throws: EnrollmentStop.denied) {
            try enrollment.enroll { loads += 1; return setup }
        }
        #expect(loads == 0 && enrollment.ready == nil)
    }

    @Test func malformedLocalFieldsNeverConstructAuthority() {
        let admission = EnrollmentAdmission()
        var constructed = 0
        let enrollment = ReviewedAuthorityEnrollment(admission: admission, validateSession: {}, makeAuthority: { _ in
            constructed += 1; throw EnrollmentStop.denied
        })
        let invalid = HelperSetupPayload(tailnet: "example.test", proposalLabel: "pilot", sourceTag: "tag:client",
            readClientID: "same", readSecret: "same", writeClientID: "same", writeSecret: "same")
        #expect(throws: LiveFailure.setupSameIDs) { try enrollment.enroll { invalid } }
        #expect(constructed == 0 && enrollment.ready == nil)
    }

    @Test func sessionRevocationDuringConfigurationLoadStopsBeforeStorage() {
        let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
        var current = true
        let enrollment = make(admission, items, keys, validateSession: {
            guard current else { throw EnrollmentStop.stale }
        })
        #expect(throws: EnrollmentStop.stale) { try enrollment.enroll { current = false; return setup } }
        #expect(items.values.isEmpty && keys.count == 0 && enrollment.ready == nil)
    }

    @Test func revocationDuringKeyEnrollmentRetainsOnlySetupMarker() {
        let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
        keys.afterEnroll = { admission.allowed = false }
        let enrollment = make(admission, items, keys)
        #expect(throws: EnrollmentStop.denied) { try enrollment.enroll { setup } }
        #expect(items.mutations == ["add:pilot-setup-v1"])
        #expect(keys.count == 1 && enrollment.ready == nil)
        admission.allowed = true
        let second = make(admission, items, keys)
        #expect(throws: MacTrustError.keyChanged) { try second.enroll { setup } }
        #expect(keys.count == 1 && second.ready == nil)
        #expect(items.mutations == ["add:pilot-setup-v1"])
    }

    @Test func malformedKeyDoesNotProduceReadyAuthorityOrRepair() {
        let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
        keys.invalid = true
        let enrollment = make(admission, items, keys)
        #expect(throws: MacTrustError.keyChanged) { try enrollment.enroll { setup } }
        #expect(enrollment.ready == nil && items.mutations == ["add:pilot-setup-v1"])
    }

    @Test func revocationAfterEachSetupMutationStopsWithoutReadyAuthority() {
        let writes = ["add:pilot-setup-v1", "add:pilot-wrapped-key-v1", "add:pilot-public-pin-v1", "add:configuration",
            "add:pilot-journal-anchor-0", "add:pilot-journal-head-v1", "add:pilot-enrolled-v1"]
        for count in 1...writes.count {
            let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
            items.afterMutation = { if items.mutations.count == count { admission.allowed = false } }
            let enrollment = make(admission, items, keys)
            #expect(throws: EnrollmentStop.denied) { try enrollment.enroll { setup } }
            #expect(items.mutations == Array(writes.prefix(count)))
            #expect(enrollment.ready == nil)
        }
    }

    @Test func noNamespaceObservationCanReplaceDeniedAdmission() {
        for present in [false, true] {
            let admission = EnrollmentAdmission(), items = EnrollmentItems(), keys = EnrollmentKeys()
            if present { items.values["pilot-intent-active-v1"] = Data("unreadable-old-state".utf8) }
            admission.allowed = false
            let enrollment = make(admission, items, keys)
            #expect(throws: EnrollmentStop.denied) { try enrollment.enroll { setup } }
            #expect(items.mutations.isEmpty && keys.count == 0 && enrollment.ready == nil)
        }
    }

    @Test func revocationDuringAdmissionInspectionIsRechecked() {
        let admission = EnrollmentAdmission()
        let lifetime = ReviewedAuthorityLifetime(admission: admission, validateSession: {})
        admission.onCheck = { lifetime.close() }
        #expect(throws: HelperXPCFailure.staleGeneration) { try lifetime.validate() }
    }

    @Test func closedOrRevokedInteractiveSignatureNeverReturnsBytes() throws {
        let admission = EnrollmentAdmission()
        let lifetime = ReviewedAuthorityLifetime(admission: admission, validateSession: {})
        let keys = EnrollmentKeys()
        let guarded = ReviewedAuthorityKeys(base: keys, lifetime: lifetime)
        keys.afterSign = { lifetime.close() }
        #expect(throws: HelperXPCFailure.staleGeneration) {
            _ = try guarded.sign(wrapped: Data(), publicKey: Data(), message: Data("dummy".utf8), reason: "dummy")
        }
    }
}
