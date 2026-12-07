import AppKit
import Darwin
import Foundation
import SwiftUI
import TailgateCore
import TailgateLive
import UniformTypeIdentifiers

/// The view model is inert until the operator explicitly activates the live session.
/// Foundation/network error descriptions and credential material never enter its status text.
@MainActor final class LiveModel: ObservableObject {
    enum CredentialField: CaseIterable {
        case readClientID, readSecret, writeClientID, writeSecret
    }

    // Reveal is transient operator UI state, never saved or restored from Keychain.
    @Published private(set) var revealedCredential: CredentialField?
    @Published var tailnet = ""
    @Published var vm = ""
    @Published var source = ""
    @Published var readClientID = ""
    @Published var readSecret = ""
    @Published var writeClientID = ""
    @Published var writeSecret = ""
    @Published private(set) var proposal = ""
    @Published private(set) var importedPurpose: String?
    @Published var review: PolicyUIReview?
    @Published var active = false
    @Published var isConfigured = false
    @Published var busy = false
    @Published var setupExpanded = true {
        didSet { if !setupExpanded { remaskCredentials() } }
    }
    @Published var status = "Live mode is inactive. No credentials or network have been accessed."

    private var controller: (any PolicyUIBackend)?
    private let openBackend: () throws -> any PolicyUIBackend
    let usesHelper: Bool

    init(bundleIdentifier: String? = Bundle.main.bundleIdentifier,
         openBackend: (() throws -> any PolicyUIBackend)? = nil) {
        usesHelper = bundleIdentifier == PolicyUIBackendFactory.localIdentifier
        self.openBackend = openBackend ?? { try PolicyUIBackendFactory.open(bundleIdentifier: bundleIdentifier) }
    }
    private var importedHandoff: Data?
    private var epoch = UUID()
    private var taskID: UUID?
    private var task: Task<Void, Never>?

    var completeSetup: Bool {
        [tailnet, vm, source, readClientID, readSecret, writeClientID, writeSecret]
            .allSatisfy { !$0.isEmpty }
    }

    func activate() {
        guard !busy, !active else { return }
        busy = true
        let id = UUID(), currentEpoch = epoch
        taskID = id
        task = Task { [weak self] in
            guard let self else { return }
            defer { self.finishTask(id) }
            var opened: (any PolicyUIBackend)?
            do {
                // The first explicit action is also the first helper/authority access.
                let backend = try self.openBackend()
                opened = backend
                let ready = try await backend.configured()
                guard self.epoch == currentEpoch, !Task.isCancelled else { backend.close(); return }
                self.controller = backend
                self.active = true
                self.isConfigured = ready
                self.setupExpanded = !ready
                if self.usesHelper {
                    self.status = ready
                        ? "Helper-owned setup is available. No credentials were read back into this form. Choose Check policy read to contact Tailscale. Policy writes are disabled."
                        : "No helper-owned setup exists. Enter all seven fields privately to create it once. No migration of old setup or network request will occur. Policy writes are disabled."
                } else {
                    self.status = ready
                        ? "Trusted live session opened with saved setup. No policy request has been sent."
                        : "Trusted live session opened without saved setup. Complete private setup before preparing a proposal. No policy request has been sent."
                }
            } catch {
                opened?.close()
                guard self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.controller = nil
                self.active = false
                self.isConfigured = false
                self.status = self.safeMessage(error, fallback: "Live mode could not open. The installed authority is unavailable or unverified. No policy request was sent.")
            }
        }
    }

    func saveConfiguration() {
        remaskCredentials()
        guard !busy, completeSetup, controller != nil, !(usesHelper && isConfigured) else { return }
        invalidateReview()
        let setup = HelperSetupPayload(tailnet: tailnet, proposalLabel: vm, sourceTag: source,
                                       readClientID: readClientID, readSecret: readSecret,
                                       writeClientID: writeClientID, writeSecret: writeSecret)
        start { [weak self] backend, currentEpoch in
            do {
                try await backend.configure(setup)
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.setupSaved()
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.review = nil
                self.setupFailed(error)
            }
        }
    }

    // Dummy-only synchronous seam for the pre-existing form regression cases.
    // Actual backend save is asynchronous and separately tested; both routes share
    // only success/failure effects. This closure is not an IPC/storage authority.
    func saveConfiguration(using save: () throws -> Void) {
        remaskCredentials()
        guard !busy, completeSetup else { return }
        invalidateReview()
        busy = true
        defer { busy = false }
        do {
            try save()
            setupSaved()
        } catch {
            setupFailed(error)
        }
    }

    private func setupSaved() {
        clearCredentials()
        setupExpanded = false
        isConfigured = true
        status = usesHelper
            ? "Helper-owned setup save confirmed. Credential fields have been cleared. No old setup was migrated and no policy request was sent. Policy writes remain disabled."
            : "Configuration saved to the app's private Keychain storage. Credential fields have been cleared. No policy request was sent."
    }

    private func setupFailed(_ error: Error) {
        remaskCredentials()
        status = safeMessage(error, fallback: "Configuration was not confirmed. No policy request was sent.")
            + " Entered values remain in this open form so you can correct the setup. They are cleared when you close the live session."
    }

    func toggleCredentialVisibility(_ field: CredentialField) {
        guard !busy else { return }
        revealedCredential = revealedCredential == field ? nil : field
    }

    func remaskCredentials() { revealedCredential = nil }

    func editProposal(_ value: String) {
        guard !busy else { return }
        invalidateReview()
        if importedHandoff != nil {
            status = "Imported context removed because its proposal was edited. This is now a manual JSON proposal; no request has been sent."
        }
        importedHandoff = nil
        importedPurpose = nil
        proposal = value
    }

    func loadPilotExample() {
        guard !usesHelper, !busy, isConfigured, controller != nil else { return }
        invalidateReview()
        start { [weak self] backend, currentEpoch in
            do {
                let bytes = try await backend.exampleProposal()
                guard let self, self.epoch == currentEpoch, !Task.isCancelled,
                      let text = String(data: bytes, encoding: .utf8) else { return }
                self.importedHandoff = nil
                self.importedPurpose = nil
                self.proposal = text
                self.status = "Draft only: your existing source tag → a fresh pilot tag, TCP 443; deny tests on 22 and 80. No request has been sent."
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.review = nil
                self.status = self.safeMessage(error, fallback: "Could not create a pilot example for this configuration.")
            }
        }
    }

    func importHandoff() {
        guard !usesHelper, !busy else { return }
        invalidateReview()
        importedHandoff = nil
        importedPurpose = nil
        busy = true
        status = "Choose an untrusted .tailgate proposal file. Import does not authenticate or make a network request."
        let id = UUID(), currentEpoch = epoch
        taskID = id
        task = Task { [weak self] in
            guard let self else { return }
            defer { self.finishTask(id) }
            let panel = NSOpenPanel()
            panel.title = "Import untrusted agent proposal"
            panel.message = "Choose a .tailgate file. Import only reads data; it does not authenticate, contact Tailscale, or authorize a write."
            panel.prompt = "Import proposal"
            panel.canChooseFiles = true
            panel.canChooseDirectories = false
            panel.allowsMultipleSelection = false
            panel.resolvesAliases = false
            panel.allowedContentTypes = [UTType(filenameExtension: "tailgate", conformingTo: .json) ?? .json]
            let response = await panel.begin()
            guard self.epoch == currentEpoch, !Task.isCancelled else { return }
            guard response == .OK, let url = panel.url else {
                self.status = "Import cancelled. No authentication, network request, or approval occurred."
                return
            }
            do {
                let bytes = try await Task.detached(priority: .userInitiated) {
                    try HandoffFile.read(url)
                }.value
                let handoff = try AgentHandoff.decode(bytes)
                guard self.epoch == currentEpoch, !Task.isCancelled else { return }
                // Preserve the immutable original bytes; the controller decodes and
                // binds this same envelope rather than trusting the editable preview.
                self.importedHandoff = bytes
                self.importedPurpose = handoff.purpose
                self.proposal = String(decoding: handoff.proposal, as: UTF8.self)
                self.status = "Agent proposal imported as untrusted data. No authentication, network request, or approval occurred. Editing its JSON removes the imported context."
            } catch {
                guard self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = "Import rejected. Choose a bounded, regular .tailgate file with no links and a valid handoff document. No authentication or network request occurred."
            }
        }
    }

    func configurationChanged() {
        guard !busy else { return }
        invalidateReview()
    }

    func discard() {
        invalidateReview()
        task?.cancel()
        status = busy
            ? "Review invalidated. Waiting for the active operation to stop; do not assume an in-flight write was undone."
            : "Review discarded. A new review and fresh Touch ID approval are required for any write."
    }

    private func invalidateReview() {
        epoch = UUID()
        review = nil
        controller?.discard()
    }

    private func safeMessage(_ error: Error, fallback: String) -> String {
        // Only these closed diagnostics are allowed into operator-visible text.
        // Never render arbitrary LocalizedError/Foundation/server descriptions.
        switch error {
        case let failure as HelperReaderFailure: return failure.errorDescription ?? fallback
        case let failure as PolicyUIStatusFailure: return failure.errorDescription ?? fallback
        case let failure as HelperXPCFailure: return failure.errorDescription ?? fallback
        case let failure as SavedSetupReadFailure: return failure.errorDescription ?? fallback
        case let failure as LiveReadFailure: return failure.errorDescription ?? fallback
        case let failure as LiveFailure: return failure.errorDescription ?? fallback
        default: return fallback
        }
    }

    private func clearCredentials() {
        remaskCredentials()
        readClientID = ""
        readSecret = ""
        writeClientID = ""
        writeSecret = ""
    }

    private func start(_ operation: @escaping @MainActor (any PolicyUIBackend, UUID) async -> Void) {
        guard !busy, let controller else { return }
        busy = true
        let id = UUID(), currentEpoch = epoch
        taskID = id
        task = Task { [weak self] in
            guard let self else { return }
            await operation(controller, currentEpoch)
            self.finishTask(id)
        }
    }

    private func finishTask(_ id: UUID) {
        guard taskID == id else { return }
        busy = false
        taskID = nil
        task = nil
    }

    func prepare() {
        guard !usesHelper, !busy, isConfigured, !proposal.isEmpty else { return }
        invalidateReview()
        let input = Data(proposal.utf8), handoff = importedHandoff
        status = "Reading the current policy and checking this candidate. No policy write is authorized."
        start { [weak self] controller, currentEpoch in
            do {
                let prepared = try await controller.prepare(proposal: input, handoff: handoff)
                guard let self else { return }
                guard self.epoch == currentEpoch, !Task.isCancelled else {
                    controller.discard(); return
                }
                self.review = prepared
                self.status = "Review the complete immutable diff and request below. No write happens until you explicitly approve with Touch ID."
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                controller.discard()
                self.review = nil
                self.status = self.safeMessage(error, fallback: "The proposal could not be prepared or validated. Check the saved setup and supported policy format. No write was authorized.")
            }
        }
    }

    func approve() {
        guard !usesHelper, !busy, let approved = review else { return }
        // Keep the exact plan visible while the biometric prompt is active. The
        // busy guard prevents another action; the controller consumes authorization.
        status = "Awaiting fresh Touch ID approval for the reviewed request."
        start { [weak self] controller, currentEpoch in
            defer {
                if let self, self.epoch == currentEpoch { self.review = nil }
            }
            do {
                let receipt = try await controller.approve(approved)
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                // The controller's receipt contract is sanitized status only.
                self.status = receipt + " Independently reading back the current policy…"
                // Safe to read after a confirmed write. A failed read is not evidence the write failed.
                do {
                    let readback = try await controller.reconcile()
                    guard self.epoch == currentEpoch, !Task.isCancelled else { return }
                    self.status = receipt + " Read-back: " + readback
                } catch {
                    guard self.epoch == currentEpoch, !Task.isCancelled else { return }
                    self.status = receipt + " Independent read-back unavailable. Use the read-only recovery button; do not resend."
                }
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = self.safeMessage(error, fallback: "The operation was not confirmed. This approval cannot be reused. Use the read-only recovery check before proposing another write.")
            }
        }
    }

    func checkPolicyRead() {
        guard usesHelper, !busy, active, isConfigured else { return }
        remaskCredentials()
        status = "Checking reader authentication and fetching the current policy. No writer authentication or policy write will be requested."
        start { [weak self] backend, currentEpoch in
            do {
                let result = try await backend.checkPolicyRead()
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = result
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = self.safeMessage(error, fallback: "Policy read was not confirmed. No policy write or automatic retry was made.")
            }
        }
    }

    func reconcile() {
        guard !usesHelper, !busy, isConfigured else { return }
        invalidateReview()
        status = "Reconciling the last operation using read-only requests. No retry will be sent."
        start { [weak self] controller, currentEpoch in
            do {
                let receipt = try await controller.reconcile()
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = receipt
            } catch {
                guard let self, self.epoch == currentEpoch, !Task.isCancelled else { return }
                self.status = self.safeMessage(error, fallback: "Recovery could not establish a definite outcome. Do not retry the write. No write was attempted by this check.")
            }
        }
    }

    func close() {
        invalidateReview()
        task?.cancel()
        clearCredentials()
        proposal = ""
        importedHandoff = nil
        importedPurpose = nil
        controller?.close()
        controller = nil
        busy = false
        taskID = nil
        task = nil
        active = false
        isConfigured = false
        status = usesHelper
            ? "Private setup session closed. Entered credentials were cleared. Policy writes remain disabled."
            : "Live session closed and pending review invalidated. Any uncertain prior write must be reconciled before another write."
    }
}

/// Separate from the offline workbench. Creating this view performs no operation.
@MainActor struct LiveWorkbench: View {
    @StateObject private var model = LiveModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(model.usesHelper ? "Tailgate / Private setup" : "Tailgate / Live policy review").font(.title2.bold())
                Spacer()
                if !model.usesHelper {
                    Button("Import agent proposal…") { model.importHandoff() }
                        .disabled(model.busy)
                }
            }
            Text(model.usesHelper
                 ? "Helper-owned setup; no migration; policy writes disabled. Saving is local only. Only Check policy read contacts Tailscale, using the reader client."
                 : "This mode can change your real tailnet. The agent may propose; only this trusted Mac app can execute an approved write.")
                .foregroundStyle(.secondary)
            if let purpose = model.importedPurpose {
                GroupBox("UNTRUSTED AGENT CONTEXT — not authorization") {
                    Text(verbatim: purpose)
                        .font(.callout).textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            Divider()
            if model.active {
                liveContents
            } else {
                Text(model.usesHelper
                     ? "Open the signed helper to check whether its own private setup exists. Old app records are left untouched. Unreadable setup is not treated as missing and cannot be replaced here."
                     : "Open a trusted session only when you are ready to use this Mac's private configuration. A development or incorrectly signed build is expected to refuse.")
                Button(model.usesHelper ? "Open private setup…" : "Open trusted live session…") { model.activate() }
                    .disabled(model.busy)
                Spacer()
            }
            Divider()
            if model.busy {
                HStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Operation in progress — duplicate actions are blocked.")
                }.accessibilityElement(children: .combine)
            }
            Text(verbatim: model.status)
                .font(.callout).textSelection(.enabled)
        }
        .padding(20)
        .frame(minWidth: 720, minHeight: 600)
        .onChange(of: scenePhase) { phase in
            if phase != .active { model.remaskCredentials() }
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            model.remaskCredentials()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didResignKeyNotification)) { _ in
            model.remaskCredentials()
        }
        .onDisappear { model.close() }
    }

    @ViewBuilder private var liveContents: some View {
        if model.usesHelper {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    configuration
                    Button("Check policy read") { model.checkPolicyRead() }
                        .disabled(model.busy || !model.isConfigured)
                    Text("Explicit read-only check: reader authentication and current policy GET only. The saved writer client is not used. No policy body or credentials are displayed; this is not a write receipt or a check of past write outcomes.")
                        .font(.caption).foregroundStyle(.secondary)
                    Button("Close private setup") { model.close() }
                }
            }
        } else if let review = model.review {
            Text("Review SHA-256").font(.caption).foregroundStyle(.secondary)
            Text(verbatim: review.fingerprint)
                .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            ScrollView {
                Text(verbatim: review.text)
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(10)
            }
            .background(Color(nsColor: .textBackgroundColor))
            .accessibilityLabel("Exact reviewed policy diff and request")
            HStack {
                Button("Discard review") { model.discard() }
                Spacer()
                Button("Approve this exact write with Touch ID…") { model.approve() }
                    .disabled(model.busy)
            }
        } else {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    configuration
                    LookupProvisionForm().disabled(model.busy)
                    HStack {
                        Text("Proposal JSON").font(.headline)
                        Spacer()
                        Button("Use a real-tag pilot example") { model.loadPilotExample() }
                            .disabled(model.busy || !model.isConfigured)
                    }
                    Text("Paste data only. Preparing checks the current policy and candidate; it does not authorize a write.")
                        .font(.callout).foregroundStyle(.secondary)
                    TextEditor(text: Binding(get: { model.proposal }, set: { model.editProposal($0) }))
                        .font(.system(.body, design: .monospaced))
                        .frame(minHeight: 180)
                        .border(Color.secondary)
                        .accessibilityLabel("Untrusted proposal JSON")
                        .disabled(model.busy)
                    HStack {
                        Button("Prepare and validate policy review…") { model.prepare() }
                            .disabled(model.busy || !model.isConfigured || model.proposal.isEmpty)
                        if model.busy {
                            Button("Invalidate pending approval") { model.discard() }
                        }
                    }
                    Divider()
                    Button("Recover last outcome (read only)") { model.reconcile() }
                        .disabled(model.busy || !model.isConfigured)
                    Text("Recovery checks the policy without retrying the write. Applying a policy does not enroll a device or assign it a tag.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }

    private var configuration: some View {
        DisclosureGroup(model.usesHelper ? "Private setup — helper-owned, create once" : "Private setup — provision policy clients once", isExpanded: $model.setupExpanded) {
            VStack(alignment: .leading, spacing: 10) {
                Text(model.usesHelper
                     ? (model.isConfigured
                        ? "Helper-owned setup is already saved and cannot be replaced here. Saved credentials are never read back into this form. Close and reopen to check saved setup, then explicitly Check policy read."
                        : "Fresh entry only: enter all seven fields, including two different OAuth clients from your admin console. Old app records are not read, copied, changed or deleted. Saving does not contact Tailscale or authorize writes. The writer pair is stored but is not used in this read-only milestone. Do not share these fields with an agent.")
                     : "Use a test tailnet and an existing source tag. Enter two different OAuth clients obtained from your admin console. Save once, then choose Use a real-tag pilot example. Do not share these fields with an agent. Nothing is written to Tailscale during setup.")
                    .font(.callout).foregroundStyle(.secondary)
                LabeledContent("Tailnet ID") { TextField("Exact tailnet ID; not the default alias", text: $model.tailnet) }
                LabeledContent("Proposal label") { TextField("Label to match in the proposal; no VM required", text: $model.vm) }
                LabeledContent("Source tag") { TextField("Existing tag allowed to connect", text: $model.source) }
                credentialField("Read client ID", placeholder: "Read-only OAuth client ID", field: .readClientID, text: $model.readClientID)
                credentialField("Read client secret", placeholder: "Read-only OAuth client secret", field: .readSecret, text: $model.readSecret)
                credentialField("Write client ID", placeholder: "Scoped writer OAuth client ID", field: .writeClientID, text: $model.writeClientID)
                credentialField("Write client secret", placeholder: "Scoped writer OAuth client secret", field: .writeSecret, text: $model.writeSecret)
                Button("Save setup privately on this Mac") { model.saveConfiguration() }
                    .disabled(model.busy || !model.completeSetup || (model.usesHelper && model.isConfigured))
                Text("A failed save keeps your entries in this open form. A successful save or closing the live session clears them. Show reveals one entered value at a time; Hide returns to editing. Saved values are never read back into this form.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .padding(.top, 8)
            .disabled(model.busy || (model.usesHelper && model.isConfigured))
            .privacySensitive()
            .onChange(of: [model.tailnet, model.vm, model.source, model.readClientID,
                           model.readSecret, model.writeClientID, model.writeSecret]) { _ in model.configurationChanged() }
        }
    }

    private func credentialField(_ label: String, placeholder: String, field: LiveModel.CredentialField,
                                 text: Binding<String>) -> some View {
        let revealed = model.revealedCredential == field
        return LabeledContent(label) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                if revealed {
                    // Read-only: no cleartext editor, undo buffer, autocorrection,
                    // clipboard action, hidden duplicate field or Keychain readback.
                    Text(verbatim: text.wrappedValue)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.disabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .accessibilityLabel(label + ", revealed")
                        .accessibilityValue(text.wrappedValue)
                } else {
                    SecureField(placeholder, text: text)
                        .autocorrectionDisabled()
                        .accessibilityLabel(label)
                }
                Button(revealed ? "Hide" : "Show") { model.toggleCredentialVisibility(field) }
                    .frame(minWidth: 48)
                    .accessibilityLabel((revealed ? "Hide " : "Show ") + label)
                    .accessibilityHint(revealed ? "Mask this value and return to editing." : "Reveal only this entered value until hidden or the window becomes inactive.")
                    .disabled(text.wrappedValue.isEmpty || model.busy)
            }
            .privacySensitive()
        }
    }
}

/// Reads only the file explicitly selected by the operator, never a proposal path.
/// Bounded descriptor reads avoid Data(contentsOf:) following a link or waiting on a FIFO.
private enum HandoffFile {
    private enum Rejected: Error { case file }

    static func read(_ url: URL) throws -> Data {
        guard url.isFileURL, url.pathExtension.lowercased() == "tailgate" else { throw Rejected.file }
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let fd = url.withUnsafeFileSystemRepresentation { path -> Int32 in
            guard let path else { return -1 }
            return Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        }
        guard fd >= 0 else { throw Rejected.file }
        defer { Darwin.close(fd) }
        var before = stat()
        guard fstat(fd, &before) == 0,
              (before.st_mode & S_IFMT) == S_IFREG, before.st_nlink == 1,
              before.st_size > 0, before.st_size <= AgentHandoff.maximumBytes else { throw Rejected.file }
        var bytes = Data(), buffer = [UInt8](repeating: 0, count: 4096)
        while bytes.count <= AgentHandoff.maximumBytes {
            let capacity = min(buffer.count, AgentHandoff.maximumBytes + 1 - bytes.count)
            let count = buffer.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, capacity)
            }
            if count == 0 { break }
            if count < 0 {
                if errno == EINTR { continue }
                throw Rejected.file
            }
            bytes.append(contentsOf: buffer.prefix(count))
        }
        var after = stat()
        guard bytes.count <= AgentHandoff.maximumBytes, bytes.count == before.st_size,
              fstat(fd, &after) == 0, after.st_nlink == 1, after.st_size == before.st_size,
              after.st_mtimespec.tv_sec == before.st_mtimespec.tv_sec,
              after.st_mtimespec.tv_nsec == before.st_mtimespec.tv_nsec,
              after.st_ctimespec.tv_sec == before.st_ctimespec.tv_sec,
              after.st_ctimespec.tv_nsec == before.st_ctimespec.tv_nsec else { throw Rejected.file }
        return bytes
    }
}
