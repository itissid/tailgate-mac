// Real LiveModel state transitions, synthetic callbacks only. Do not activate
// a trusted session or construct any View: no Keychain, app or network access.
import Foundation
import TailgateCore
import TailgateLive

private enum SyntheticFailure: Error, CustomStringConvertible {
    case rejected
    var description: String { "synthetic-private-error-description" }
}
private enum CheckFailure: Error { case invariant }

@MainActor private final class DummyTransport: PolicyUITransport {
    var operations: [HelperXPCOperation] = []
    var closeCount = 0
    var configured = false
    var failStatus = false
    var failConfigure = false
    var setupStatus: HelperSetupStatus?
    var pendingOperation: HelperXPCOperation?
    var suspended: CheckedContinuation<Data, Error>?
    var approveReceived: HelperPolicyApproval?
    let reviewID = UUID()
    let reviewText = "Exact synthetic review\nUTF-8: π\n"
    var invalidReview = false

    func send(_ operation: HelperXPCOperation, payload: Data) async throws -> Data {
        operations.append(operation)
        let input = try HelperOperationPayloadCodec.decodeInput(payload, for: operation)
        if pendingOperation == operation {
            return try await withCheckedThrowingContinuation { suspended = $0 }
        }
        let output: HelperOperationOutput
        switch operation {
        case .status:
            if failStatus { throw SyntheticFailure.rejected }
            output = .status(setupStatus ?? (configured ? .configured : .notConfigured))
        case .configure:
            guard case .configure = input else { throw CheckFailure.invariant }
            if failConfigure { throw SyntheticFailure.rejected }
            configured = true; output = .none
        case .example: output = .example(Compiler.example)
        case .prepareProposal, .prepareHandoff:
            let fingerprint = PolicyUIReview.digest(reviewText)
            let json = try JSONSerialization.data(withJSONObject: ["version": 1,
                "handle": reviewID.uuidString, "reviewBytes": Data(reviewText.utf8).base64EncodedString(),
                "fingerprint": invalidReview ? String(repeating: "0", count: 64) : fingerprint], options: [.sortedKeys, .withoutEscapingSlashes])
            // Return malformed data without passing it through the production encoder.
            if invalidReview { return json }
            let review = try JSONDecoder().decode(HelperPolicyReview.self, from: json)
            output = .review(review)
        case .approvePolicy:
            guard case .approval(let approval) = input else { throw CheckFailure.invariant }
            approveReceived = approval
            output = .policyWrite(.policyApplied)
        case .reconcile: output = .reconciliation(.matchesCandidate)
        case .discard, .close: output = .none
        default: throw CheckFailure.invariant
        }
        return try HelperOperationPayloadCodec.encodeOutput(output, for: operation)
    }
    func close() {
        closeCount += 1
        let continuation = suspended
        suspended = nil
        continuation?.resume(throwing: HelperXPCFailure.cancelled)
    }
}

@main @MainActor private struct SetupFormHarness {
    typealias Field = LiveModel.CredentialField

    static func require(_ condition: @autoclosure () -> Bool) throws {
        guard condition() else { throw CheckFailure.invariant }
    }

    static func fixture() -> LiveModel {
        let model = LiveModel()
        model.tailnet = "example.test"
        model.vm = "fixture-vm"
        model.source = "tag:fixture-source"
        model.readClientID = "synthetic reader identifier"
        model.readSecret = "synthetic reader material"
        model.writeClientID = "synthetic writer identifier"
        model.writeSecret = "synthetic writer material"
        // No activate(): these values test UI state, not provisioning validity.
        return model
    }

    static func values(_ model: LiveModel) -> [String] {
        [model.tailnet, model.vm, model.source, model.readClientID,
         model.readSecret, model.writeClientID, model.writeSecret]
    }

    static func privateValues(_ model: LiveModel) -> [String] { Array(values(model).dropFirst(3)) }

    static func run(_ scenario: String) throws {
        switch scenario {
        case "initial":
            let model = LiveModel()
            try require(Field.allCases.count == 4)
            try require(values(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil)
            try require(!model.active && !model.busy && !model.isConfigured)
        case "reveal-hide":
            let model = fixture()
            let original = values(model)
            for field in Field.allCases {
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == field)
                try require(values(model) == original)
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == nil)
                try require(values(model) == original)
            }
        case "switch-reveal":
            let model = fixture()
            let original = values(model)
            for field in Field.allCases {
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == field)
                try require(values(model) == original)
            }
            model.remaskCredentials()
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
        case "edit-while-revealed":
            let model = fixture()
            model.toggleCredentialVisibility(.readSecret)
            model.readSecret = "edited synthetic text"
            model.toggleCredentialVisibility(.readSecret)
            try require(model.readSecret == "edited synthetic text")
            try require(model.revealedCredential == nil)
        case "failure-retry-success":
            let model = fixture()
            let original = values(model)
            try require(original.count == 7 && model.completeSetup)
            var attempts = 0
            for _ in 0..<2 {
                model.toggleCredentialVisibility(.writeSecret)
                var stateAtSave = false
                model.saveConfiguration(using: {
                    attempts += 1
                    stateAtSave = model.revealedCredential == nil && model.busy
                    throw SyntheticFailure.rejected
                })
                try require(stateAtSave)
                try require(values(model) == original)
                try require(model.revealedCredential == nil)
                try require(!model.busy && !model.isConfigured && model.setupExpanded)
                try require(!model.status.contains(SyntheticFailure.rejected.description))
                try require(model.status.contains("remain in this open form"))
            }
            model.writeSecret = "corrected synthetic writer text"
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 3)
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(Array(values(model).prefix(3)) == Array(original.prefix(3)))
            try require(model.revealedCredential == nil)
            try require(model.isConfigured && !model.busy && !model.setupExpanded)
        case "typed-failure":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration(using: { throw LiveFailure.settings })
            try require(values(model) == original)
            try require(model.revealedCredential == nil && !model.busy)
            try require(model.status.contains(LiveFailure.settings.rawValue))
            try require(model.status.contains("remain in this open form"))
        case "success-clears":
            let model = fixture()
            model.toggleCredentialVisibility(.writeSecret)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 1)
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil)
            try require(model.isConfigured && !model.setupExpanded && !model.busy)
        case "close-clears":
            let model = fixture()
            model.saveConfiguration(using: { throw SyntheticFailure.rejected })
            model.toggleCredentialVisibility(.readSecret)
            model.close()
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil && !model.active && !model.isConfigured)
            model.close() // Repeated close must be harmless.
            try require(privateValues(model).allSatisfy(\.isEmpty))
            let reopened = LiveModel()
            try require(values(reopened).allSatisfy(\.isEmpty))
            try require(reopened.revealedCredential == nil)
        case "collapse-remasks":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.setupExpanded = false
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
            model.setupExpanded = true
            try require(model.revealedCredential == nil)
        case "incomplete-guard":
            let model = fixture()
            model.writeSecret = ""
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 0 && !model.busy && !model.isConfigured)
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
        case "busy-guard":
            let model = fixture()
            let original = values(model)
            model.busy = true
            model.toggleCredentialVisibility(.readSecret)
            try require(model.revealedCredential == nil)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 0 && model.busy)
            try require(values(model) == original)
        case "inactive-save":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration() // No controller; must not touch authority.
            try require(values(model) == original)
            try require(model.revealedCredential == nil)
            try require(!model.active && !model.isConfigured && !model.busy)
        default:
            throw CheckFailure.invariant
        }
    }

    static func settle(_ model: LiveModel) async throws {
        for _ in 0..<2000 {
            if !model.busy { return }
            await Task.yield()
        }
        throw CheckFailure.invariant
    }

    static func filledHelper(_ transport: DummyTransport) -> LiveModel {
        let model = LiveModel(bundleIdentifier: PolicyUIBackendFactory.localIdentifier,
                              openBackend: { HelperPolicyUIBackend(transport: transport) })
        model.tailnet = "example.test"; model.vm = "fixture-vm"; model.source = "tag:fixture-source"
        model.readClientID = "synthetic-reader"; model.readSecret = "synthetic-reader-material"
        model.writeClientID = "synthetic-writer"; model.writeSecret = "synthetic-writer-material"
        return model
    }

    static func runHelper(_ scenario: String) async throws {
        switch scenario {
        case "helper-no-fallback":
            var local = 0, production = 0
            do {
                _ = try PolicyUIBackendFactory.open(bundleIdentifier: PolicyUIBackendFactory.localIdentifier,
                    helper: { local += 1; throw SyntheticFailure.rejected },
                    production: { production += 1; throw CheckFailure.invariant })
                throw CheckFailure.invariant
            } catch SyntheticFailure.rejected { }
            try require(local == 1 && production == 0)
            do {
                _ = try PolicyUIBackendFactory.open(bundleIdentifier: "dev.tailgate.mac",
                    helper: { local += 1; throw CheckFailure.invariant },
                    production: { production += 1; throw SyntheticFailure.rejected })
                throw CheckFailure.invariant
            } catch SyntheticFailure.rejected { }
            try require(local == 1 && production == 1)
        case "helper-real-client-source-denied":
            var sourceCalls = 0, productionCalls = 0
            let model = LiveModel(bundleIdentifier: PolicyUIBackendFactory.localIdentifier, openBackend: {
                try PolicyUIBackendFactory.open(bundleIdentifier: PolicyUIBackendFactory.localIdentifier,
                    helper: { HelperPolicyUIBackend(transport: HelperXPCClient(source: {
                        sourceCalls += 1
                        throw HelperXPCFailure.untrusted
                    })) },
                    production: { productionCalls += 1; throw CheckFailure.invariant })
            })
            try require(sourceCalls == 0 && productionCalls == 0)
            model.activate(); try await settle(model)
            try require(sourceCalls == 1 && productionCalls == 0)
            try require(!model.active && !model.isConfigured && model.review == nil)
            try require(model.status.contains("could not be verified"))
        case "helper-inert-missing":
            let transport = DummyTransport(); transport.failStatus = true
            let model = filledHelper(transport)
            try require(transport.operations.isEmpty && transport.closeCount == 0)
            model.activate(); try await settle(model)
            try require(transport.operations == [.status] && transport.closeCount > 0)
            try require(!model.active && !model.isConfigured && !model.busy && model.review == nil)
            try require(!model.status.contains(SyntheticFailure.rejected.description))
            model.saveConfiguration(); try await settle(model)
            try require(transport.operations == [.status])
        case "helper-legacy-blocked":
            let transport = DummyTransport(); transport.setupStatus = .legacyBlocked
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            try require(!model.active && !model.isConfigured)
            try require(model.status.contains("verified handoff") && transport.operations == [.status])
        case "helper-save-retains":
            let transport = DummyTransport(); let model = filledHelper(transport)
            let original = values(model)
            model.activate(); try await settle(model)
            try require(model.active && !model.isConfigured && model.usesHelper)
            transport.failConfigure = true
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration(); try await settle(model)
            try require(values(model) == original && model.revealedCredential == nil)
            try require(!model.isConfigured && !model.busy)
            try require(model.status.contains("remain in this open form"))
            try require(!model.status.contains(SyntheticFailure.rejected.description))
            transport.failConfigure = false
            model.saveConfiguration(); try await settle(model)
            try require(model.isConfigured && !model.setupExpanded && !model.busy)
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(transport.operations == [.status, .configure, .configure])
        case "helper-review-approval":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.loadPilotExample(); try await settle(model)
            try require(model.proposal == String(decoding: Compiler.example, as: UTF8.self))
            model.prepare(); try await settle(model)
            try require(model.review?.text == transport.reviewText)
            try require(model.review?.id == transport.reviewID)
            try require(!transport.operations.contains(.approvePolicy))
            model.approve(); try await settle(model)
            try require(transport.approveReceived?.handle == transport.reviewID)
            try require(transport.approveReceived?.displayedFingerprint == PolicyUIReview.digest(transport.reviewText))
            try require(model.review == nil && model.status.contains("matches the candidate"))
            try require(transport.operations == [.status, .example, .prepareProposal, .approvePolicy, .reconcile])
            model.approve(); try await settle(model)
            try require(transport.operations.filter { $0 == .approvePolicy }.count == 1)
        case "helper-discard-revokes":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.editProposal(String(decoding: Compiler.example, as: UTF8.self))
            model.prepare(); try await settle(model)
            try require(model.review != nil)
            let before = transport.closeCount
            model.discard(); model.approve()
            try require(model.review == nil && transport.closeCount > before)
            try require(!transport.operations.contains(.approvePolicy))
        case "helper-cancel-suspended":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.editProposal(String(decoding: Compiler.example, as: UTF8.self))
            transport.pendingOperation = .prepareProposal
            model.prepare()
            for _ in 0..<2000 { if transport.suspended != nil { break }; await Task.yield() }
            try require(transport.suspended != nil)
            model.discard(); try await settle(model)
            try require(model.review == nil && transport.suspended == nil)
            model.approve(); try require(!transport.operations.contains(.approvePolicy))
        case "helper-close-suspended-save":
            let transport = DummyTransport(); let model = filledHelper(transport)
            model.activate(); try await settle(model)
            transport.pendingOperation = .configure
            model.saveConfiguration()
            for _ in 0..<2000 { if transport.suspended != nil { break }; await Task.yield() }
            try require(transport.suspended != nil)
            model.close()
            for _ in 0..<12 { await Task.yield() }
            try require(privateValues(model).allSatisfy(\.isEmpty) && !model.isConfigured && !model.active && !model.busy)
            try require(transport.suspended == nil)
        case "helper-reject-altered-review":
            let transport = DummyTransport(); transport.configured = true; transport.invalidReview = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.editProposal(String(decoding: Compiler.example, as: UTF8.self))
            model.prepare(); try await settle(model)
            try require(model.review == nil)
            model.approve(); try require(!transport.operations.contains(.approvePolicy))
        default: throw CheckFailure.invariant
        }
    }

    static func main() async {
        guard CommandLine.arguments.count == 2 else { exit(2) }
        do {
            let name = CommandLine.arguments[1]
            if name.hasPrefix("helper-") { try await runHelper(name) }
            else { try run(name) }
            print("PASS")
        } catch {
            // Only a fixed verdict escapes; never render an error or field value.
            print("FAIL")
            exit(1)
        }
    }
}
