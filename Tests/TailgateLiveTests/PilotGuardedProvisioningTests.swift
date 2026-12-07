import Foundation
import Security
import Testing
@testable import TailgateLive

// Actual authority algorithm, entirely synthetic storage/key providers. No
// PilotItems, LocalInstall, Keychain, biometric or network access is constructed.
private enum ProvisioningRevoked: Error { case session }

@MainActor private final class ProvisioningItems: PilotAuthorityStorage {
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

@MainActor private final class ProvisioningKeys: PilotAuthorityKeys {
    var enrollments = 0
    var afterEnrollment: (() -> Void)?
    func enroll() throws -> (wrapped: Data, publicKey: Data) {
        enrollments += 1; afterEnrollment?()
        // Standard public P-256 generator, not a private key.
        let hex = "04" + "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296" +
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        let chars = Array(hex)
        let pin = Data(stride(from: 0, to: chars.count, by: 2).map { UInt8(String(chars[$0...$0 + 1]), radix: 16)! })
        return (Data("synthetic-wrapped-marker".utf8), pin)
    }
    func sign(wrapped: Data, publicKey: Data, message: Data, reason: String) throws -> Data {
        Issue.record("Provisioning must not sign a message")
        throw ProvisioningRevoked.session
    }
}

@MainActor struct PilotGuardedProvisioningTests {
    private let bytes = Data("synthetic-configuration".utf8)
    private let initialWrites = [
        "add:pilot-setup-v1", "add:pilot-wrapped-key-v1", "add:pilot-public-pin-v1", "add:configuration",
        "add:pilot-journal-anchor-0", "add:pilot-journal-head-v1", "add:pilot-enrolled-v1"
    ]
    private let secondWrites = [
        "add:pilot-intent-active-v1", "add:lookup-reader", "add:pilot-journal-anchor-1",
        "replace:pilot-journal-head-v1", "delete:pilot-intent-active-v1"
    ]

    @Test func revokedBeforeFirstMutationCreatesNoRecordOrKey() {
        let items = ProvisioningItems(), keys = ProvisioningKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        #expect(throws: ProvisioningRevoked.session) {
            try authority.store(slot: "configuration", value: bytes, validateProvisioning: { throw ProvisioningRevoked.session })
        }
        #expect(items.values.isEmpty && items.mutations.isEmpty && keys.enrollments == 0)
    }

    @Test func revocationDuringEnrollmentLeavesOnlyDurableSetupMarkerAndNeverRepairsIt() {
        let items = ProvisioningItems(), keys = ProvisioningKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        var valid = true
        keys.afterEnrollment = { valid = false }
        #expect(throws: ProvisioningRevoked.session) {
            try authority.store(slot: "configuration", value: bytes, validateProvisioning: {
                guard valid else { throw ProvisioningRevoked.session }
            })
        }
        #expect(items.mutations == [initialWrites[0]])
        #expect(Set(items.values.keys) == ["pilot-setup-v1"])
        #expect(keys.enrollments == 1)
        // A new connection with a valid guard must not reinterpret the partial
        // namespace as fresh, finish setup, delete its marker, or enroll again.
        #expect(throws: MacTrustError.keyChanged) {
            try authority.store(slot: "configuration", value: bytes, validateProvisioning: {})
        }
        #expect(throws: MacTrustError.keyChanged) { _ = try authority.load(slot: "configuration") }
        #expect(items.mutations == [initialWrites[0]] && keys.enrollments == 1)
    }

    @Test func revocationAfterEveryInitialMutationStopsAtItsExactDurablePrefix() {
        for count in 1...initialWrites.count {
            let items = ProvisioningItems(), keys = ProvisioningKeys()
            let authority = PilotAuthority(items: items, keys: keys)
            var valid = true
            items.afterMutation = { if items.mutations.count == count { valid = false } }
            #expect(throws: ProvisioningRevoked.session) {
                try authority.store(slot: "configuration", value: bytes, validateProvisioning: {
                    guard valid else { throw ProvisioningRevoked.session }
                })
            }
            #expect(items.mutations == Array(initialWrites.prefix(count)))
            #expect(!items.mutations.contains(where: { $0.hasPrefix("delete:") }))
            #expect(keys.enrollments == (count == 1 ? 0 : 1))
        }
    }

    @Test func secondConfigurationChecksEveryMutationIncludingAnchorHeadAndLeaseCleanup() throws {
        for count in 1...secondWrites.count {
            let items = ProvisioningItems(), keys = ProvisioningKeys()
            let authority = PilotAuthority(items: items, keys: keys)
            try authority.store(slot: "configuration", value: bytes)
            items.mutations = []
            var valid = true
            items.afterMutation = { if items.mutations.count == count { valid = false } }
            #expect(throws: ProvisioningRevoked.session) {
                try authority.store(slot: "lookup-reader", value: Data("synthetic-lookup".utf8), validateProvisioning: {
                    guard valid else { throw ProvisioningRevoked.session }
                })
            }
            #expect(items.mutations == Array(secondWrites.prefix(count)))
            #expect(keys.enrollments == 1)
            if count < secondWrites.count {
                #expect(items.values["pilot-intent-active-v1"] != nil)
                #expect(throws: MacTrustError.unresolvedIntent) { try authority.assertNoUnresolvedIntents() }
            }
        }
    }

    @Test func successfulGuardUsesSameSevenWritesAndDoesNotBecomeAnOverride() throws {
        let items = ProvisioningItems(), keys = ProvisioningKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        var checks = 0
        try authority.store(slot: "configuration", value: bytes, validateProvisioning: { checks += 1 })
        #expect(items.mutations == initialWrites && keys.enrollments == 1)
        #expect(checks >= initialWrites.count + 2)
        #expect(try authority.load(slot: "configuration") == bytes)
        #expect(throws: MacTrustError.alreadyProvisioned) {
            try authority.store(slot: "configuration", value: Data("replacement".utf8), validateProvisioning: {})
        }
        #expect(items.mutations == initialWrites)
        #expect(try authority.load(slot: "configuration") == bytes)
    }

    @Test func guardErrorsNeverBecomeMissingReplayFallbackOrPermissionToMutate() throws {
        for error in [MacTrustError.missing, .replay] {
            let items = ProvisioningItems(), keys = ProvisioningKeys()
            let authority = PilotAuthority(items: items, keys: keys)
            #expect(throws: error) {
                try authority.store(slot: "configuration", value: bytes, validateProvisioning: { throw error })
            }
            #expect(items.mutations.isEmpty && keys.enrollments == 0)
            try authority.store(slot: "configuration", value: bytes)
            items.mutations = []
            #expect(throws: error) {
                try authority.store(slot: "lookup-reader", value: bytes, validateProvisioning: { throw error })
            }
            #expect(items.mutations.isEmpty)
            #expect(throws: error) {
                try authority.store(slot: "receipt", value: bytes, validateProvisioning: { throw error })
            }
            #expect(items.mutations.isEmpty && items.values["receipt"] == nil)
        }
    }

    @Test func guardIsPerCallAndPublicLegacyStoreBehaviorIsUnchanged() throws {
        let items = ProvisioningItems(), keys = ProvisioningKeys()
        let authority = PilotAuthority(items: items, keys: keys)
        #expect(throws: ProvisioningRevoked.session) {
            try authority.store(slot: "configuration", value: bytes, validateProvisioning: { throw ProvisioningRevoked.session })
        }
        try authority.store(slot: "configuration", value: bytes)
        #expect(items.mutations == initialWrites && keys.enrollments == 1)
    }
}
