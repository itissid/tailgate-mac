// Exercise the real agent-window models and shared helper facade with synthetic
// callbacks only. No View, app launch, stdin/stdout broker, Keychain or network.
import Foundation
import TailgateCore
import TailgateLive

private enum TestFailure: Error { case invariant }
private enum PrivateFailure: Error, CustomStringConvertible {
    case injected
    var description: String { "synthetic-private-error-never-emit" }
}
@MainActor private final class FakePolicyBackend: PolicyUIBackend {
    let plan: PolicyUIReview
    var configuredCount = 0, prepares = 0, approvals = 0, closes = 0
    var configuredFailure: Error?, prepareFailure: Error?, approvalFailure: Error?
    var configuredValue = true
    var onPrepare: (() async -> Void)?, onApprove: (() async -> Void)?
    var approved: PolicyUIReview?, handoff: Data?, proposal: Data?
    init() throws {
        let text = "EXACT SYNTHETIC REVIEW\nAllow tcp 443 only.\n"
        plan = try PolicyUIReview(id: UUID(), bytes: Data(text.utf8), fingerprint: PolicyUIReview.digest(text))
    }
    func configured() async throws -> Bool {
        configuredCount += 1
        if let configuredFailure { throw configuredFailure }
        return configuredValue
    }
    func configure(_ setup: HelperSetupPayload) async throws { throw PrivateFailure.injected }
    func checkPolicyRead() async throws -> String { throw PrivateFailure.injected }
    func exampleProposal() async throws -> Data { throw PrivateFailure.injected }
    func prepare(proposal: Data, handoff: Data?) async throws -> PolicyUIReview {
        prepares += 1; self.proposal = proposal; self.handoff = handoff
        await onPrepare?()
        if let prepareFailure { throw prepareFailure }
        return plan
    }
    func approve(_ review: PolicyUIReview) async throws -> String {
        approvals += 1; approved = review
        await onApprove?()
        if let approvalFailure { throw approvalFailure }
        return "Policy write confirmed."
    }
    func reconcile() async throws -> String { throw PrivateFailure.injected }
    func discard() { closes += 1 }
    func close() { closes += 1 }
}
@MainActor private final class FakeTransport: PolicyUITransport {
    var calls: [HelperXPCOperation] = []
    var request: Data?, response = Data(), failure: Error?
    func send(_ operation: HelperXPCOperation, payload: Data) async throws -> Data {
        calls.append(operation); request = payload
        if let failure { throw failure }
        return response
    }
    var closes = 0
    func close() { closes += 1 }
}
@main @MainActor private struct AgentWindowHarness {
    static func require(_ ok: @autoclosure () -> Bool) throws {
        guard ok() else { throw TestFailure.invariant }
    }
    static let frame = Data("TAILGATE/1\nSynthetic agent purpose\n\n{}".utf8)
    static func received(_ model: SubmissionModel) throws { model.receive(frame, handoff: try AgentHandoff.decode(frame)) }
    static func spin(_ condition: () -> Bool) async throws {
        for _ in 0..<1000 {
            if condition() { return }
            try await Task.sleep(nanoseconds: 100_000)
        }
        throw TestFailure.invariant
    }
    static func run(_ scenario: String) async throws {
        switch scenario {
        case "missing-helper":
            var helperCalls = 0, productionCalls = 0
            var receipts: [SubmissionReceipt] = []
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: {
                try PolicyUIBackendFactory.open(bundleIdentifier: "dev.tailgate.local-review", helper: {
                    helperCalls += 1; throw HelperXPCFailure.untrusted
                }, production: { productionCalls += 1; throw PrivateFailure.injected })
            }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
            try received(model); model.approve(); model.prepare(); model.prepare()
            try require(helperCalls == 1 && productionCalls == 0)
            try require(receipts.map(\.status) == [.rejected] && model.review == nil)
        case "exact-review":
            let fake = try FakePolicyBackend(); var receipts: [SubmissionReceipt] = []
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
            try received(model); model.approve(); try require(fake.approvals == 0)
            model.prepare(); try await spin { model.review != nil }
            try require(fake.prepares == 1 && fake.handoff == frame && fake.proposal == Data("{}".utf8))
            try require(model.review?.text == fake.plan.text && model.review?.fingerprint == PolicyUIReview.digest(fake.plan.text))
            model.approve(); model.approve(); try await spin { !receipts.isEmpty }
            try require(fake.approvals == 1 && fake.approved?.text == fake.plan.text)
            try require(receipts.map(\.status) == [.applied] && fake.closes == 1 && model.review == nil)
            try require(String(decoding: receipts[0].jsonLine, as: UTF8.self) == "{\"version\":1,\"status\":\"applied\",\"write_outcome\":\"applied\",\"enrollment\":\"not_confirmed\"}\n")
        case "unconfigured", "prepare-denied", "reader-error":
            let fake = try FakePolicyBackend(); var receipts: [SubmissionReceipt] = []
            if scenario == "unconfigured" { fake.configuredValue = false }
            if scenario == "reader-error" { fake.configuredFailure = HelperXPCFailure.unavailable }
            if scenario == "prepare-denied" { fake.prepareFailure = HelperXPCFailure.rejected }
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
            try received(model); model.prepare(); try await spin { !receipts.isEmpty }
            model.approve(); try require(receipts.map(\.status) == [.rejected] && fake.approvals == 0 && fake.closes == 1)
            try require(fake.prepares == (scenario == "prepare-denied" ? 1 : 0))
        case "approval-unknown":
            for failure in [HelperXPCFailure.unavailable, .cancelled, .rejected, .staleGeneration] {
                let fake = try FakePolicyBackend(); fake.approvalFailure = failure; var receipts: [SubmissionReceipt] = []
                let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
                try received(model); model.prepare(); try await spin { model.review != nil }
                model.approve(); try await spin { !receipts.isEmpty }; model.approve(); model.prepare()
                try require(receipts.map(\.status) == [.unknown] && fake.approvals == 1 && fake.prepares == 1 && fake.closes == 1)
            }
            try require(SubmissionModel.executionReceipt(for: PrivateFailure.injected) == .unknown)
            try require(SubmissionModel.executionReceipt(for: LiveFailure.stale) == .stale)
            try require(SubmissionModel.executionReceipt(for: LiveFailure.signature) == .declined)
        case "disconnect-before-approve", "expired-review", "expired-session", "other-instance":
            let fake = try FakePolicyBackend(); var receipts: [SubmissionReceipt] = []
            var connected = true, conflict = false, clock = ContinuousClock.now
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { connected }, instanceConflict: { conflict }, now: { clock })
            try received(model); model.prepare(); try await spin { model.review != nil }
            if scenario == "disconnect-before-approve" { connected = false }
            if scenario == "other-instance" { conflict = true }
            if scenario == "expired-review" { clock = clock.advanced(by: .seconds(121)) }
            if scenario == "expired-session" { clock = clock.advanced(by: .seconds(301)) }
            model.approve()
            try require(fake.approvals == 0 && fake.closes == 1 && receipts.count == 1)
            try require(receipts[0].status == ((scenario.hasPrefix("expired")) ? .expired : .declined))
        case "cancel-prepare", "cancel-approval":
            let fake = try FakePolicyBackend(); var receipts: [SubmissionReceipt] = []
            var resume: CheckedContinuation<Void, Never>?
            let suspended: () async -> Void = { await withCheckedContinuation { resume = $0 } }
            if scenario == "cancel-prepare" { fake.onPrepare = suspended } else { fake.onApprove = suspended }
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
            try received(model); model.prepare()
            if scenario == "cancel-approval" { try await spin { model.review != nil }; model.approve() }
            try await spin { resume != nil }; model.interrupt(); resume?.resume()
            try await Task.sleep(nanoseconds: 5_000_000)
            try require(receipts.map(\.status) == [scenario == "cancel-prepare" ? .declined : .unknown])
            try require(model.review == nil && fake.closes == 1)
            model.approve(); try require(fake.approvals == (scenario == "cancel-approval" ? 1 : 0))
        case "local-lookup-rejected":
            var opens = 0, values: [Data] = [], codes: [Int32] = []
            let model = LookupModel(bundleIdentifier: "dev.tailgate.local-review", controllerFactory: { opens += 1; throw PrivateFailure.injected }, emit: { values.append($0); codes.append($1) }, instanceConflict: { false })
            model.receive(Data("TAILGATE-LOOKUP/1\nsynthetic-vm\nname,tags\n".utf8)); model.fetch(); model.approve()
            try require(opens == 0 && values == [Data("{\"version\":1,\"status\":\"rejected\"}\n".utf8)] && codes == [2])
            try require(model.note.contains("not available") && model.review == nil && model.phase == .finished)
        case "cancel-before-task":
            let fake = try FakePolicyBackend(); var receipts: [SubmissionReceipt] = []
            let model = SubmissionModel(bundleIdentifier: "dev.tailgate.mac", backendFactory: { fake }, emit: { receipts.append($0) }, callerConnected: { true }, instanceConflict: { false })
            try received(model); model.prepare(); model.interrupt()
            try await Task.sleep(nanoseconds: 5_000_000)
            try require(fake.configuredCount == 0 && fake.prepares == 0 && fake.approvals == 0)
            try require(receipts.map(\.status) == [.declined] && fake.closes == 1)
        case "developer-route":
            let fake = try FakePolicyBackend(); var helpers = 0, production = 0
            let backend = try PolicyUIBackendFactory.open(bundleIdentifier: "dev.tailgate.mac", helper: { helpers += 1; throw PrivateFailure.injected }, production: { production += 1; return fake })
            _ = try await backend.configured()
            try require(helpers == 0 && production == 1 && fake.configuredCount == 1)
            var opens = 0, values: [Data] = []
            let lookup = LookupModel(bundleIdentifier: "dev.tailgate.mac", controllerFactory: { opens += 1; throw PrivateFailure.injected }, emit: { data, _ in values.append(data) }, instanceConflict: { false })
            lookup.receive(Data("TAILGATE-LOOKUP/1\nsynthetic-vm\nname\n".utf8))
            try require(opens == 0 && values.isEmpty && lookup.phase == .waiting)
            lookup.fetch()
            try require(opens == 1 && values == [Data("{\"version\":1,\"status\":\"rejected\"}\n".utf8)])
        case "local-submission-rejected":
            for action in ["receive", "start", "prepare", "approve"] {
                let fake = try FakePolicyBackend(); var opens = 0, receipts: [SubmissionReceipt] = []
                let model = SubmissionModel(bundleIdentifier: "dev.tailgate.local-review",
                    backendFactory: { opens += 1; return fake }, emit: { receipts.append($0) },
                    callerConnected: { true }, instanceConflict: { false })
                try require(model.readOnly && model.note.contains("policy writes disabled"))
                if action == "receive" { try received(model) }
                if action == "start" { model.start() }
                if action == "prepare" { model.prepare() }
                if action == "approve" { model.approve() }
                try await Task.sleep(nanoseconds: 5_000_000)
                try require(opens == 0 && fake.configuredCount == 0 && fake.prepares == 0 && fake.approvals == 0)
                try require(receipts.map(\.status) == [.rejected] && model.review == nil)
                model.start(); model.prepare(); model.approve()
                try require(receipts.map(\.status) == [.rejected])
            }
        case "helper-facade-readonly":
            let fake = FakeTransport(); let backend = HelperPolicyUIBackend(transport: fake)
            let text = "Synthetic exact bytes\n"
            let review = try PolicyUIReview(id: UUID(), bytes: Data(text.utf8), fingerprint: PolicyUIReview.digest(text))
            do { _ = try await backend.approve(review); throw TestFailure.invariant }
            catch HelperXPCFailure.rejected { }
            do { _ = try await backend.prepare(proposal: Compiler.example, handoff: frame); throw TestFailure.invariant }
            catch HelperXPCFailure.rejected { }
            try require(fake.calls.isEmpty && fake.request == nil)
        default: throw TestFailure.invariant
        }
    }
    static func main() async {
        do { guard CommandLine.arguments.count == 2 else { throw TestFailure.invariant }; try await run(CommandLine.arguments[1]); print("PASS") }
        catch { print("FAIL"); exit(1) }
    }
}
