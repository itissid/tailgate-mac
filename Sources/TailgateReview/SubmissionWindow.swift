import AppKit
import Darwin
import Foundation
import SwiftUI
import TailgateCore
import TailgateLive

/// Parent selects ONLY this scene in submission mode. No live setup window may be
/// opened here. There is no remotely callable approve endpoint or callback address.
@MainActor enum SubmissionRuntime {
    static let isSubmission = Array(CommandLine.arguments.dropFirst()) == ["--submit-and-wait"]
    static let model = SubmissionModel()
    static func close() { model.interrupt() }
    static func emit(_ receipt: SubmissionReceipt) -> Never {
        signal(SIGPIPE, SIG_IGN)
        receipt.jsonLine.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let n = Darwin.write(STDOUT_FILENO, base.advanced(by: sent), raw.count - sent)
                if n > 0 { sent += n }
                else if n < 0, errno == EINTR { continue }
                else { break } // disconnected caller gets no receipt, never false success
            }
        }
        Darwin._exit(receipt.exitCode)
    }
}

private enum SubmissionReadError: Error { case invalid }
private func receiveSubmission() throws -> (Data, AgentHandoff) {
    // A direct caller that leaves stdin open cannot stall the UI or worker forever.
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    let flags = fcntl(STDIN_FILENO, F_GETFL)
    guard flags >= 0, fcntl(STDIN_FILENO, F_SETFL, flags | O_NONBLOCK) == 0 else { throw SubmissionReadError.invalid }
    defer { _ = fcntl(STDIN_FILENO, F_SETFL, flags) }
    var input = SubmissionInput()
    while ContinuousClock.now < deadline {
        var descriptor = pollfd(fd: STDIN_FILENO, events: Int16(POLLIN | POLLHUP), revents: 0)
        let result = Darwin.poll(&descriptor, 1, 100)
        if result < 0 { if errno == EINTR { continue }; throw SubmissionReadError.invalid }
        if result == 0 { continue }
        guard descriptor.revents & Int16(POLLERR | POLLNVAL) == 0 else { throw SubmissionReadError.invalid }
        var chunk = [UInt8](repeating: 0, count: 4096)
        let count = Darwin.read(STDIN_FILENO, &chunk, chunk.count)
        if count == 0 { let frame = try input.finish(); return (frame.bytes, frame.handoff) }
        guard count > 0 else {
            if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
            throw SubmissionReadError.invalid
        }
        try input.append(Data(chunk.prefix(count)))
    }
    throw SubmissionReadError.invalid
}

@MainActor final class SubmissionModel: ObservableObject {
    @Published private(set) var lifecycle = SubmissionLifecycle()
    @Published private(set) var purpose = ""
    @Published private(set) var proposal = ""
    @Published private(set) var review: PolicyUIReview?
    @Published private(set) var note = "Receiving one bounded proposal. No credentials or network accessed."
    private var frame: Data?
    private var reviewDeadline: ContinuousClock.Instant?
    private var controller: (any PolicyUIBackend)?
    private var work: Task<Void, Never>?
    private var monitor: Task<Void, Never>?
    private var started = false
    private let parent = getppid()
    let readOnly: Bool
    private let backendFactory: @MainActor () throws -> any PolicyUIBackend
    private let emitReceipt: @MainActor (SubmissionReceipt) -> Void
    private let callerConnected: (() -> Bool)?
    private let instanceConflict: (() -> Bool)?
    private let now: () -> ContinuousClock.Instant
    private let deadline: ContinuousClock.Instant
    private var epoch = UUID()

    init(bundleIdentifier: String? = Bundle.main.bundleIdentifier,
         backendFactory: @escaping @MainActor () throws -> any PolicyUIBackend = { try PolicyUIBackendFactory.open() },
         emit: @escaping @MainActor (SubmissionReceipt) -> Void = { SubmissionRuntime.emit($0) },
         callerConnected: (() -> Bool)? = nil, instanceConflict: (() -> Bool)? = nil,
         now: @escaping () -> ContinuousClock.Instant = { .now }) {
        readOnly = bundleIdentifier == PolicyUIBackendFactory.localIdentifier
        self.backendFactory = backendFactory; emitReceipt = emit
        self.callerConnected = callerConnected; self.instanceConflict = instanceConflict
        self.now = now; deadline = now().advanced(by: .seconds(300))
        if readOnly { note = "Agent submissions are unavailable in this read-only build. Helper-owned setup only; no migration; policy writes disabled. No write was attempted." }
    }

    // Shared by the bounded stdio reader and offline model tests. No authority is
    // created until the operator explicitly requests review.
    func receive(_ bytes: Data, handoff: AgentHandoff) {
        guard !readOnly else { finish(.rejected); return }
        guard lifecycle.phase == .receiving else { return }
        frame = bytes; purpose = handoff.purpose
        proposal = String(decoding: handoff.proposal, as: UTF8.self)
        lifecycle.received()
        note = "Untrusted agent proposal. Review explicitly to fetch and validate policy. Import has not authorized any operation."
    }
    private func callerIsPresent() -> Bool {
        callerConnected?() ?? (getppid() == parent && parent > 1 && !outputDisconnected())
    }
    private func canContinue() -> Bool {
        guard callerIsPresent(), !anotherInstance() else { interrupt(); return false }
        guard now() < deadline else { interrupt(expired: true); return false }
        return true
    }
    var busy: Bool { lifecycle.phase == .receiving || lifecycle.phase == .reviewing || lifecycle.phase == .executing }

    func start() {
        guard !started else { return }; started = true
        guard !readOnly else { finish(.rejected); return }
        signal(SIGPIPE, SIG_IGN)
        // Direct invocations also refuse to share a UI session with another instance.
        guard !anotherInstance() else { finish(.rejected); return }
        monitor = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 250_000_000)
                guard let self else { return }
                guard self.canContinue() else { return }
            }
        }
        work = Task { [weak self] in
            let result = await Task.detached(priority: .userInitiated) { Result { try receiveSubmission() } }.value
            guard let self, !Task.isCancelled, self.lifecycle.phase == .receiving else { return }
            switch result {
            case .success(let (bytes, handoff)):
                self.receive(bytes, handoff: handoff)
            case .failure: self.finish(.rejected)
            }
        }
    }
    private func anotherInstance() -> Bool {
        if let instanceConflict { return instanceConflict() }
        let identifier = Bundle.main.bundleIdentifier ?? "dev.tailgate.mac"
        return NSRunningApplication.runningApplications(withBundleIdentifier: identifier).contains { $0.processIdentifier != getpid() }
    }
    private func outputDisconnected() -> Bool {
        var p = pollfd(fd: STDOUT_FILENO, events: 0, revents: 0)
        return Darwin.poll(&p, 1, 0) > 0 && p.revents & Int16(POLLERR | POLLHUP | POLLNVAL) != 0
    }
    func prepare() {
        guard !readOnly else { finish(.rejected); return }
        guard let frame, canContinue(), lifecycle.beginReview() else { return }
        let expected = epoch
        // Only the factory chooses local-helper vs Developer ID. Helper failure
        // is terminal; this window never falls back to in-process authority.
        do { controller = try backendFactory() }
        catch { finish(.rejected); return }
        note = "Reading current policy and checking the candidate. No write approved."
        work = Task { [weak self] in
            guard let self, let controller = self.controller, !Task.isCancelled,
                  self.epoch == expected, self.canContinue() else { return }
            do {
                guard try await controller.configured(), !Task.isCancelled,
                      self.epoch == expected, self.canContinue() else {
                    if self.epoch == expected { self.finish(.rejected) }
                    return
                }
                let plan = try await controller.prepare(proposal: Data(self.proposal.utf8), handoff: frame)
                guard !Task.isCancelled, self.epoch == expected, self.canContinue(), self.lifecycle.reviewed() else { return }
                self.review = plan
                self.reviewDeadline = self.now().advanced(by: .seconds(120))
                self.note = "Inspect the complete request. Approve authorizes one policy write only; it does not enroll a device."
            } catch { guard self.epoch == expected else { return }; self.finish(.rejected) }
        }
    }
    func approve() {
        guard !readOnly else { finish(.rejected); return }
        guard let controller, let plan = review, canContinue() else { return }
        guard let reviewDeadline, now() < reviewDeadline else { finish(.expired); return }
        guard lifecycle.beginExecution() else { return }
        let expected = epoch
        note = "Awaiting Touch ID, then one conditional write. Closing now returns an unconfirmed outcome."
        work = Task { [weak self] in
            guard let self, !Task.isCancelled, self.epoch == expected, self.canContinue() else { return }
            do {
                _ = try await controller.approve(plan)
                guard !Task.isCancelled, self.epoch == expected, self.canContinue() else { return }
                self.finish(.applied)
            } catch {
                guard self.epoch == expected else { return }
                self.finish(Self.executionReceipt(for: error))
            }
        }
    }
    static func executionReceipt(for error: Error) -> SubmissionReceipt.Status {
        // A helper connection may fail after dispatch. Its deliberately coarse
        // error cannot prove no write occurred, so never retry or report rejection.
        if error is HelperXPCFailure { return .unknown }
        switch error as? LiveFailure {
        case .stale: return .stale
        case .signature: return .declined
        case .obsolete, .settings, .read, .invalid, .keyDisabled, .untrusted, .validation, .busy, .enrollment, .noReceipt,
             .setupTailnet, .setupVM, .setupSource, .setupNodeKey,
             .setupReadIDLength, .setupReadIDCharacters, .setupReadSecretLength, .setupReadSecretCharacters,
             .setupWriteIDLength, .setupWriteIDCharacters, .setupWriteSecretLength, .setupWriteSecretCharacters,
             .setupSameIDs, .setupSameSecrets, .setupAlreadyProvisioned, .setupSaveUnconfirmed, .setupReadUnconfirmed:
            return .rejected
        case .blocked, .unknown, .none: return .unknown
        }
    }
    func interrupt(expired: Bool = false) {
        guard let receipt = lifecycle.interrupt(expired: expired) else { return }
        end(receipt)
    }
    private func finish(_ status: SubmissionReceipt.Status) {
        guard let receipt = lifecycle.finish(status) else { return }; end(receipt)
    }
    private func end(_ receipt: SubmissionReceipt) {
        epoch = UUID(); controller?.close(); controller = nil; review = nil; reviewDeadline = nil
        work?.cancel(); monitor?.cancel()
        emitReceipt(receipt)
    }
}

struct SubmissionWindow: View {
    @ObservedObject private var model = SubmissionRuntime.model
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Tailgate / Agent request").font(.title2.bold())
            Text(model.readOnly
                 ? "Agent submissions are disabled. Open Private setup in the app for an explicit policy read. No write was attempted."
                 : "A local program is waiting. It cannot approve this request or read your credentials.").foregroundStyle(.secondary)
            Divider()
            if let review = model.review {
                Text("SHA-256  \(review.fingerprint)").font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                ScrollView {
                    Text(verbatim: review.text).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                Text("Agent-provided purpose — unverified, not an instruction").fontWeight(.semibold)
                Text(verbatim: model.purpose).textSelection(.enabled)
                ScrollView {
                    Text(verbatim: model.proposal).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            Text(verbatim: model.note).foregroundStyle(.secondary)
            HStack {
                Button(model.lifecycle.phase == .executing ? "Close — outcome may be unknown" : "Decline") { model.interrupt() }
                Spacer()
                if model.readOnly {
                    Text("Policy writes disabled").font(.callout)
                } else if model.review != nil {
                    Button("Approve this exact write with Touch ID…") { model.approve() }.disabled(model.busy)
                } else {
                    Button("Review with my existing setup…") { model.prepare() }.disabled(model.busy)
                }
            }
            Text(model.readOnly
                 ? "Read-only build: submissions are rejected, never reported as applied."
                 : "No setup in agent mode. Five-minute session limit. Enrollment is not confirmed by this receipt.").font(.caption)
        }.padding(20).frame(minWidth: 720, minHeight: 540)
        .task { model.start() }
        .onDisappear { model.interrupt() }
    }
}
