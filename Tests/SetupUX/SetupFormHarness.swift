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
    var failRead = false
    var legacyConfigureAck = false
    var setupFailure: HelperReaderFailure?
    var statusFailure: HelperReaderFailure?
    var readFailure: HelperReaderFailure?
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
            if let statusFailure { output = .statusFailure(statusFailure) }
            else { output = .status(setupStatus ?? (configured ? .configured : .notConfigured)) }
        case .configure:
            guard case .configure = input else { throw CheckFailure.invariant }
            if failConfigure { throw SyntheticFailure.rejected }
            if let setupFailure { output = .setup(.failed(setupFailure)) }
            else { configured = true; output = legacyConfigureAck ? .none : .setup(.saved) }
        case .checkPolicyRead:
            guard case .none = input, payload.isEmpty else { throw CheckFailure.invariant }
            if failRead { throw SyntheticFailure.rejected }
            if let readFailure { output = .policyRead(.failed(readFailure)) }
            else { output = .policyRead(.policyReadable) }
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

/// Explicit Developer ID fake keeps coverage of the existing live view model's
/// immutable approval/reconciliation flow without opening production authority.
@MainActor private final class DummyDeveloperBackend: PolicyUIBackend {
    let review: PolicyUIReview
    var prepares = 0, approvals = 0, reads = 0, reconciliations = 0
    init() throws {
        let text = "Exact synthetic Developer ID review\n"
        review = try PolicyUIReview(id: UUID(), bytes: Data(text.utf8), fingerprint: PolicyUIReview.digest(text))
    }
    func configured() async throws -> Bool { true }
    func configure(_ setup: HelperSetupPayload) async throws { throw CheckFailure.invariant }
    func checkPolicyRead() async throws -> String { reads += 1; throw CheckFailure.invariant }
    func exampleProposal() async throws -> Data { Compiler.example }
    func prepare(proposal: Data, handoff: Data?) async throws -> PolicyUIReview { prepares += 1; return review }
    func approve(_ review: PolicyUIReview) async throws -> String {
        guard review.id == self.review.id && review.text == self.review.text,
              PolicyUIReview.digest(review.text) == self.review.fingerprint else { throw CheckFailure.invariant }
        approvals += 1
        return "Synthetic policy write confirmed."
    }
    func reconcile() async throws -> String { reconciliations += 1; return "Synthetic current policy observation." }
    func discard() { }
    func close() { }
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

    static func failure(step: HelperReaderFailure.Step, reason: HelperReaderFailure.Reason,
                        status: HelperReaderFailure.HTTPStatus? = nil) throws -> HelperReaderFailure {
        var object: [String: Any] = ["step": step.rawValue, "reason": reason.rawValue]
        if let status { object["httpStatus"] = status.rawValue }
        return try JSONDecoder().decode(HelperReaderFailure.self, from: JSONSerialization.data(withJSONObject: object))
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
            try require(model.status.contains("did not admit fresh setup") && transport.operations == [.status])
        case "helper-save-retains":
            let transport = DummyTransport(); let model = filledHelper(transport)
            let original = values(model)
            model.activate(); try await settle(model)
            try require(model.active && !model.isConfigured && model.usesHelper)
            try require(model.status.contains("No helper-owned setup exists"))
            model.checkPolicyRead(); try await settle(model)
            try require(transport.operations == [.status])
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
            try require(model.status.contains("Helper-owned setup save confirmed"))
            try require(model.status.contains("Policy writes remain disabled"))
        case "helper-save-reopen-explicit-read":
            let transport = DummyTransport(); let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.saveConfiguration(); try await settle(model)
            try require(model.isConfigured && privateValues(model).allSatisfy(\.isEmpty))
            try require(transport.operations == [.status, .configure])
            try require(!model.status.contains("Policy read confirmed"))
            model.close(); model.activate(); try await settle(model)
            try require(model.active && model.isConfigured && privateValues(model).allSatisfy(\.isEmpty))
            try require(transport.operations == [.status, .configure, .status])
            model.checkPolicyRead(); model.checkPolicyRead(); try await settle(model)
            try require(transport.operations == [.status, .configure, .status, .checkPolicyRead])
            try require(model.status.contains("Policy read confirmed") && model.status.contains("not a write receipt"))
            try require(transport.approveReceived == nil)
        case "helper-read-diagnostics":
            for step: HelperReaderFailure.Step in [.readerOAuth, .policyGET, .policyResponse, .readerUnconfirmed] {
                let transport = DummyTransport(); transport.configured = true
                transport.readFailure = try failure(step: step, reason: .httpRejected, status: .forbidden)
                let model = filledHelper(transport)
                model.activate(); try await settle(model)
                model.checkPolicyRead(); try await settle(model)
                try require(model.isConfigured && !model.busy)
                try require(model.status.contains(step.rawValue) && model.status.contains("HTTP 403"))
                try require(model.status.contains("No policy write was attempted") && model.status.contains("No automatic retry"))
                try require(!model.status.contains("Policy read confirmed"))
                try require(transport.operations == [.status, .checkPolicyRead] && transport.approveReceived == nil)
            }
            let transport = DummyTransport(); transport.configured = true; transport.failRead = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.checkPolicyRead(); try await settle(model)
            try require(transport.operations == [.status, .checkPolicyRead] && transport.closeCount > 0)
            try require(!model.status.contains(SyntheticFailure.rejected.description))
            try require(!model.status.contains("Policy read confirmed"))
        case "helper-invalid-field-before-transport":
            let transport = DummyTransport(); let model = filledHelper(transport)
            model.readSecret = "synthetic value containing copied whitespace"
            let original = values(model)
            model.activate(); try await settle(model)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration(); try await settle(model)
            try require(transport.operations == [.status])
            try require(values(model) == original && model.revealedCredential == nil && !model.isConfigured)
            try require(model.status.contains(LiveFailure.setupReadSecretCharacters.rawValue))
        case "helper-typed-setup-errors":
            let transport = DummyTransport(); let model = filledHelper(transport), original = values(model)
            model.activate(); try await settle(model)
            transport.setupFailure = try failure(step: .validation, reason: .readSecretCharacters)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration(); try await settle(model)
            try require(values(model) == original && model.revealedCredential == nil && !model.isConfigured)
            try require(model.status.contains(LiveFailure.setupReadSecretCharacters.rawValue))
            transport.setupFailure = try failure(step: .storeVerify, reason: .saveUnconfirmed)
            model.saveConfiguration(); try await settle(model)
            try require(values(model) == original && !model.isConfigured)
            try require(model.status.contains("immutable slot may already exist"))
            try require(!model.status.contains("save confirmed"))
            try require(transport.operations == [.status, .configure, .configure])
        case "helper-legacy-ack-not-confirmed":
            let transport = DummyTransport(); transport.legacyConfigureAck = true
            let model = filledHelper(transport), original = values(model)
            model.activate(); try await settle(model)
            model.toggleCredentialVisibility(.writeSecret)
            model.saveConfiguration(); try await settle(model)
            try require(!model.isConfigured && values(model) == original && model.revealedCredential == nil)
            try require(!model.status.contains("save confirmed"))
            try require(transport.operations == [.status, .configure])
        case "helper-typed-status-errors":
            for reason: HelperReaderFailure.Reason in [.accessDenied, .storeUnavailable, .partialConfiguration] {
                let transport = DummyTransport()
                transport.statusFailure = try failure(step: .storeRead, reason: reason)
                let model = filledHelper(transport), original = values(model)
                model.activate(); try await settle(model)
                try require(!model.active && !model.isConfigured)
                try require(model.status.contains("Helper storeRead"))
                try require(!model.status.contains("No helper-owned setup exists"))
                model.saveConfiguration(); model.checkPolicyRead(); try await settle(model)
                try require(transport.operations == [.status] && values(model) == original)
            }
        case "helper-close-suspended-read":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            transport.pendingOperation = .checkPolicyRead
            model.checkPolicyRead()
            for _ in 0..<2000 { if transport.suspended != nil { break }; await Task.yield() }
            try require(transport.suspended != nil)
            model.close()
            for _ in 0..<12 { await Task.yield() }
            try require(!model.active && !model.isConfigured && !model.busy && model.review == nil)
            try require(model.status.contains("Private setup session closed"))
            try require(transport.operations == [.status, .checkPolicyRead] && transport.suspended == nil)
        case "helper-developer-path-unchanged":
            let backend = try DummyDeveloperBackend()
            let model = LiveModel(bundleIdentifier: "dev.tailgate.mac", openBackend: { backend })
            model.activate(); try await settle(model)
            try require(model.active && model.isConfigured && !model.usesHelper)
            model.checkPolicyRead(); try await settle(model)
            try require(backend.reads == 0)
            model.loadPilotExample(); try await settle(model)
            model.prepare(); try await settle(model)
            try require(model.review?.text == backend.review.text && backend.prepares == 1 && backend.approvals == 0)
            model.approve(); try await settle(model)
            try require(backend.approvals == 1 && backend.reconciliations == 1 && model.review == nil)
            try require(model.status.contains("Synthetic current policy observation"))
            model.approve(); try require(backend.approvals == 1)
        case "helper-readonly-guards":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport)
            model.activate(); try await settle(model)
            model.editProposal(String(decoding: Compiler.example, as: UTF8.self))
            let text = "Synthetic immutable review\n"
            let review = try PolicyUIReview(id: UUID(), bytes: Data(text.utf8), fingerprint: PolicyUIReview.digest(text))
            model.review = review
            model.importHandoff(); model.loadPilotExample(); model.prepare(); model.approve(); model.reconcile()
            try await settle(model)
            try require(transport.operations == [.status])
            let backend = HelperPolicyUIBackend(transport: transport)
            do { _ = try await backend.exampleProposal(); throw CheckFailure.invariant }
            catch HelperXPCFailure.rejected { }
            do { _ = try await backend.prepare(proposal: Compiler.example, handoff: nil); throw CheckFailure.invariant }
            catch HelperXPCFailure.rejected { }
            do { _ = try await backend.prepare(proposal: Data(), handoff: Data()); throw CheckFailure.invariant }
            catch HelperXPCFailure.rejected { }
            do { _ = try await backend.approve(review); throw CheckFailure.invariant }
            catch HelperXPCFailure.rejected { }
            do { _ = try await backend.reconcile(); throw CheckFailure.invariant }
            catch HelperXPCFailure.rejected { }
            try require(transport.operations == [.status] && transport.approveReceived == nil)
        case "helper-unreadable-not-missing":
            for status: HelperSetupStatus in [.storeUnavailable, .integrityUnverified, .invalidConfiguration, .partialConfiguration] {
                let transport = DummyTransport(); transport.setupStatus = status
                let model = filledHelper(transport), original = values(model)
                model.activate(); try await settle(model)
                try require(!model.active && !model.isConfigured && !model.busy)
                try require(!model.status.contains("No helper-owned setup exists"))
                if status == .storeUnavailable { try require(model.status.contains("unreadable, not confirmed missing")) }
                model.saveConfiguration(); model.checkPolicyRead(); try await settle(model)
                try require(transport.operations == [.status] && values(model) == original)
            }
        case "helper-saved-cannot-replace":
            let transport = DummyTransport(); transport.configured = true
            let model = filledHelper(transport), original = values(model)
            model.activate(); try await settle(model)
            try require(model.active && model.isConfigured && !model.setupExpanded)
            try require(model.status.contains("No credentials were read back"))
            model.saveConfiguration(); try await settle(model)
            try require(values(model) == original && transport.operations == [.status])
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
            let text = "Synthetic immutable review\n"
            do {
                _ = try PolicyUIReview(id: UUID(), bytes: Data(text.utf8), fingerprint: String(repeating: "0", count: 64))
                throw CheckFailure.invariant
            } catch HelperXPCFailure.invalidMessage { }
            do {
                _ = try PolicyUIReview(id: UUID(), bytes: Data([0xff]), fingerprint: String(repeating: "0", count: 64))
                throw CheckFailure.invariant
            } catch HelperXPCFailure.invalidMessage { }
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
