import Foundation
import Security
import Testing
@testable import TailgateLive

// Fake-only: no PilotItems/LocalInstall construction or Security API calls.
private struct ReadinessPrivateError: Error, CustomStringConvertible {
    var description: String { "synthetic-private-error-must-not-escape" }
}

@MainActor private final class ReadinessItems: PilotAuthorityStorage {
    var values: [String: Data] = [:]
    var operations: [String] = []
    var slots: [String] = []
    var diagnostic = PilotStoreDiagnostic()
    var failAt: Int?
    var failureStage: PilotStoreDiagnostic.Stage?
    var failureStatus: OSStatus?
    var failAfterAdd = false
    var corruptRead: Int?
    var readCount = 0
    var acceptDuplicate = false
    var keepDeleted = false

    private func fail() throws -> Never {
        if let failureStage { diagnostic.begin(failureStage) }
        if let failureStatus { try diagnostic.check(failureStatus) }
        throw ReadinessPrivateError()
    }

    private func step(_ name: String, _ slot: String, _ stage: PilotStoreDiagnostic.Stage) throws {
        operations.append(name); slots.append(slot)
        diagnostic.begin(stage)
        if operations.count == failAt { try fail() }
    }

    func add(_ slot: String, _ value: Data) throws {
        try step("add", slot, .itemAdd)
        if values[slot] != nil, !acceptDuplicate { try diagnostic.check(errSecDuplicateItem) }
        values[slot] = value
        if failAfterAdd { try fail() }
    }

    func get(_ slot: String) throws -> Data {
        try step("get", slot, .itemRead)
        readCount += 1
        if readCount == corruptRead { return Data("wrong-public-dummy".utf8) }
        guard let value = values[slot] else { try diagnostic.check(errSecItemNotFound); throw ReadinessPrivateError() }
        return value
    }

    func replace(_ slot: String, _ value: Data) throws {
        try step("replace", slot, .itemReplace)
        values[slot] = value
    }

    func delete(_ slot: String) throws {
        try step("delete", slot, .itemDelete)
        if !keepDeleted { values.removeValue(forKey: slot) }
    }
}

@MainActor struct PilotReadinessTests {
    private func run(_ store: ReadinessItems) -> String {
        PilotReadiness.run(store: store, diagnostic: { store.diagnostic })
    }

    @Test func readyStillRequiresCreateReadDuplicateReplaceDeleteAndAbsence() {
        let store = ReadinessItems()
        #expect(run(store) == "ready")
        #expect(store.operations == ["add", "get", "add", "replace", "get", "delete", "get"])
        #expect(store.values.isEmpty)
        #expect(Set(store.slots).count == 1)
        #expect(store.slots.first?.hasPrefix("self-check-") == true)
    }

    @Test func addFailureIdentifiesEachProductionLayerWithoutRetryOrRollback() {
        for stage: PilotStoreDiagnostic.Stage in [.identity, .interaction, .filesystem, .keychainOpen,
                                                 .filesystemBefore, .aclBuild, .itemAdd, .itemFind,
                                                 .itemStore, .persistedACL, .filesystemAfter] {
            let store = ReadinessItems()
            store.failAt = 1
            store.failureStage = stage
            store.failureStatus = errSecInteractionNotAllowed
            #expect(run(store) == "dummy-add-not-confirmed:" + stage.rawValue + ":" + String(errSecInteractionNotAllowed))
            #expect(store.operations == ["add"])
        }
        // Persistence followed by ACL verification failure is not permission to delete.
        let store = ReadinessItems()
        store.failAfterAdd = true
        store.failureStage = .persistedACL
        #expect(run(store) == "dummy-add-not-confirmed:persisted-acl:unconfirmed")
        #expect(store.operations == ["add"])
        #expect(store.values.count == 1)
    }

    @Test func storeFailuresAreCapturedBeforeCleanupOverwritesTheDiagnostic() {
        let cases: [(Int, String, String)] = [
            (2, "dummy-read-not-confirmed", "item-read"),
            (3, "dummy-unique-add-not-confirmed", "item-add"),
            (4, "dummy-replace-not-confirmed", "item-replace"),
            (5, "dummy-replace-not-confirmed", "item-read")
        ]
        for (position, check, stage) in cases {
            let store = ReadinessItems()
            store.failAt = position
            store.failureStatus = errSecAuthFailed
            #expect(run(store) == check + ":" + stage + ":" + String(errSecAuthFailed))
            #expect(Array(store.operations.suffix(2)) == ["delete", "get"])
            #expect(store.values.isEmpty)
        }
    }

    @Test func cleanupErrorsOverrideReadinessAndIdentifyDeleteOrVerification() {
        for (position, stage) in [(6, "item-delete"), (7, "item-read")] {
            let store = ReadinessItems()
            store.failAt = position
            store.failureStatus = errSecInteractionNotAllowed
            #expect(run(store) == "dummy-cleanup-not-confirmed:" + stage + ":" + String(errSecInteractionNotAllowed))
        }
        let store = ReadinessItems()
        store.keepDeleted = true
        #expect(run(store) == "dummy-cleanup-not-confirmed")
    }

    @Test func oracleMismatchesDoNotInventAnOSFailureOrSkipCleanup() {
        for read in [1, 2] {
            let store = ReadinessItems()
            store.corruptRead = read
            #expect(run(store) == (read == 1 ? "dummy-read-not-confirmed" : "dummy-replace-not-confirmed"))
            #expect(store.values.isEmpty)
        }
        let store = ReadinessItems()
        store.acceptDuplicate = true
        #expect(run(store) == "dummy-unique-add-not-confirmed")
        #expect(store.values.isEmpty)
    }

    @Test func arbitraryErrorsAndUnknownStatusPayloadsNeverEscape() {
        for status: OSStatus? in [nil, OSStatus(-99999)] {
            let store = ReadinessItems()
            store.failAt = 1
            store.failureStatus = status
            #expect(run(store) == "dummy-add-not-confirmed:item-add:" + (status == nil ? "unconfirmed" : "other"))
        }
    }
}
