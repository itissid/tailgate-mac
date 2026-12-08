import Foundation
import TailgateCore

/// Construct only from trusted saved setup inside the credential-owning process.
/// There is deliberately no writer credential, supplied policy, or supplied inventory.
public struct LiveTagPreviewConfiguration {
    public let tailnet: String
    public let proposalLabel: String
    public let sourceTag: String
    public let reader: OAuthCredential

    public init(tailnet: String, proposalLabel: String, sourceTag: String, reader: OAuthCredential) {
        self.tailnet = tailnet; self.proposalLabel = proposalLabel; self.sourceTag = sourceTag; self.reader = reader
    }
}

public enum LiveTagPreviewValidationFailure: String, Codable, Sendable {
    case rejected, unavailable, unconfirmed
}
public enum LiveTagPreviewServerValidation: Codable, Equatable, Sendable {
    case validated
    case notValidated(LiveTagPreviewValidationFailure)
}

/// Display data, not an approval or a plan accepted by any policy writer. Only
/// the planner constructs it; the exact candidate and full normalized diff agree.
public struct LiveTagPreviewReview: Identifiable, Sendable {
    public let id: UUID
    public let proposalLabel: String
    public let sourceTag: String
    public let destinationTag: String
    public let etag: String
    public let candidate: Data
    public let diff: String
    public let serverValidation: LiveTagPreviewServerValidation
}

/// Closed diagnostics: never retain/echo an underlying error or response body.
public enum LiveTagPreviewFailure: String, Error, LocalizedError {
    case configuration = "Trusted preview configuration could not be loaded or is invalid. No policy write was attempted."
    case unsupportedPolicy = "The live policy or configured source is outside the supported tag-only subset. No policy fields were stripped, rewritten, or applied."
    case invalidDocument = "The live policy or preview is outside bounded, unambiguous strict JSON and review limits. No policy write was attempted."
    case invalidProposal = "The proposal, destination freshness, or inventory tags do not meet the compiler contract. No policy write was attempted."
    case occupiedTag = "The proposed destination tag is already present in device inventory. Fetch a new preview. No policy write was attempted."
    case stale = "Policy or inventory changed during preview. Fetch a new preview; no policy write was attempted."
    case obsolete = "The preview session was invalidated or expired. No policy write was attempted."
    case busy = "Another preview is in progress."
    public var errorDescription: String? { rawValue }
}

/// Automatic, read-only planning. No trust/journal/enclave, policy-apply method,
/// credential persistence, or approval interface. A handle is owned locally for
/// at most 120 seconds and is never write authority. Read snapshots are observations,
/// not locks; any future write path must independently prepare and authorize a plan.
@MainActor public final class LiveTagPreview {
    public typealias ConfigurationLoader = @MainActor () throws -> LiveTagPreviewConfiguration
    public typealias SessionValidator = @MainActor @Sendable () throws -> Void
    private let loadConfiguration: ConfigurationLoader
    private let validateSession: SessionValidator
    private let makeAPI: (String, @escaping SessionValidator) throws -> TailnetAPI
    private let destination: () -> String
    private let clock: () -> ContinuousClock.Instant
    private var generation = UUID()
    private var busy = false
    private var retained: (review: LiveTagPreviewReview, deadline: ContinuousClock.Instant)?

    public convenience init(loadConfiguration: @escaping ConfigurationLoader,
                            validateSession: @escaping SessionValidator = {}) {
        self.init(loadConfiguration: loadConfiguration, validateSession: validateSession,
                  makeAPI: { tailnet, validate in
                      try TailnetAPI(tailnet: tailnet, transport: LiveTagPreviewTransport(
                        tailnet: tailnet, underlying: PinnedHTTPS(), validate: validate))
                  })
    }

    // Tests replace only the transport under the production HTTP request builder.
    convenience init(loadConfiguration: @escaping ConfigurationLoader, validateSession: @escaping SessionValidator = {},
                     transport: any HTTPTransport, destination: @escaping () -> String = LiveTagPreview.freshDestination,
                     clock: @escaping () -> ContinuousClock.Instant = { .now }) {
        self.init(loadConfiguration: loadConfiguration, validateSession: validateSession,
                  makeAPI: { tailnet, validate in
                      try TailnetAPI(tailnet: tailnet, transport: LiveTagPreviewTransport(
                        tailnet: tailnet, underlying: transport, validate: validate))
                  },
                  destination: destination, clock: clock)
    }

    private init(loadConfiguration: @escaping ConfigurationLoader, validateSession: @escaping SessionValidator,
                 makeAPI: @escaping (String, @escaping SessionValidator) throws -> TailnetAPI,
                 destination: @escaping () -> String = LiveTagPreview.freshDestination,
                 clock: @escaping () -> ContinuousClock.Instant = { .now }) {
        self.loadConfiguration = loadConfiguration; self.validateSession = validateSession
        self.makeAPI = makeAPI; self.destination = destination; self.clock = clock
    }

    nonisolated private static func freshDestination() -> String {
        "tag:workload-pilot-" + UUID().uuidString.lowercased().replacingOccurrences(of: "-", with: "").prefix(24)
    }

    public var currentReview: LiveTagPreviewReview? {
        guard let retained, clock() < retained.deadline else { return nil }
        do { try check(generation) } catch { return nil }
        return retained.review
    }

    /// Disconnect/installer invalidation must discard the connection's planner.
    public func discard() { generation = UUID(); retained = nil }

    private func check(_ epoch: UUID) throws {
        guard !Task.isCancelled, generation == epoch else { throw LiveTagPreviewFailure.obsolete }
        do { try validateSession() } catch { throw LiveTagPreviewFailure.obsolete }
    }

    public func prepare() async throws -> LiveTagPreviewReview {
        guard !busy else { throw LiveTagPreviewFailure.busy }
        busy = true
        defer { busy = false }
        discard()
        let epoch = generation, deadline = clock().advanced(by: .seconds(120))
        try check(epoch)
        let configuration: LiveTagPreviewConfiguration, proposal: Data, api: TailnetAPI, tag: String
        do {
            configuration = try loadConfiguration()
            tag = destination()
            proposal = try JSONSerialization.data(withJSONObject: [
                "version": 1, "vm": configuration.proposalLabel, "mode": "browser", "tag": tag,
                "grants": [["src": configuration.sourceTag, "dst": tag, "protocol": "tcp", "ports": [443]]],
                "tests": [["src": configuration.sourceTag, "dst": tag, "protocol": "tcp", "allow": [443], "deny": [22, 80]]]
            ], options: [.sortedKeys, .withoutEscapingSlashes])
            guard try Compiler.preflightLive(proposal: proposal, vm: configuration.proposalLabel,
                                             source: configuration.sourceTag) == "browser" else {
                throw LiveTagPreviewFailure.configuration
            }
            api = try makeAPI(configuration.tailnet, { try self.check(epoch) })
        } catch { throw LiveTagPreviewFailure.configuration }
        try check(epoch)
        let base = try await policy(api, configuration.reader, epoch)
        let devices = try await inventory(api, configuration.reader, epoch)
        let occupiedTags = Set(devices.flatMap(\.tags))
        guard !occupiedTags.contains(tag) else { throw LiveTagPreviewFailure.occupiedTag }
        let compiled: CompiledPolicy, diff: String
        do {
            compiled = try Compiler.compileLive(proposal: proposal, base: base.bytes, vm: configuration.proposalLabel,
                                                source: configuration.sourceTag, occupiedTags: occupiedTags)
            diff = try Compiler.reviewDiff(base: base.bytes, candidate: compiled.candidate)
            guard compiled.candidate.count <= 65_536, diff.utf8.count <= 131_072 else {
                throw LiveTagPreviewFailure.invalidDocument
            }
        } catch {
            switch error {
            case PolicyError.unsupportedBase: throw LiveTagPreviewFailure.unsupportedPolicy
            case PolicyError.invalidProposal, PolicyError.assertionMismatch: throw LiveTagPreviewFailure.invalidProposal
            default: throw LiveTagPreviewFailure.invalidDocument
            }
        }
        try check(epoch)
        let validation: LiveTagPreviewServerValidation
        do {
            try await api.validate(compiled.candidate, using: configuration.reader)
            validation = .validated
        } catch {
            try check(epoch)
            switch error {
            case TailnetAPIError.credentialRejected, TailnetAPIError.validationFailed:
                validation = .notValidated(.rejected)
            case TailnetAPIError.unavailable: validation = .notValidated(.unavailable)
            default: validation = .notValidated(.unconfirmed)
            }
        }
        try check(epoch)
        // Validation does not lock the current policy or the inventory. A changed
        // ETag, even with identical bytes, invalidates this observation; no retry.
        let freshBase = try await policy(api, configuration.reader, epoch)
        guard base.etag == freshBase.etag, base.bytes == freshBase.bytes else { throw LiveTagPreviewFailure.stale }
        let freshDevices = try await inventory(api, configuration.reader, epoch)
        guard devices.sorted(by: { $0.id < $1.id }) == freshDevices.sorted(by: { $0.id < $1.id }) else {
            throw LiveTagPreviewFailure.stale
        }
        try check(epoch)
        guard clock() < deadline else { throw LiveTagPreviewFailure.obsolete }
        let review = LiveTagPreviewReview(id: UUID(), proposalLabel: configuration.proposalLabel,
                                          sourceTag: configuration.sourceTag, destinationTag: compiled.tag,
                                          etag: base.etag, candidate: compiled.candidate, diff: diff, serverValidation: validation)
        retained = (review, deadline)
        return review
    }

    private func policy(_ api: TailnetAPI, _ reader: OAuthCredential, _ epoch: UUID) async throws -> PolicySnapshot {
        try check(epoch)
        do {
            let result = try await api.getPolicy(using: reader)
            try check(epoch)
            return result
        } catch {
            try check(epoch)
            if let failure = error as? LiveReadFailure, failure.resource == .policy { throw failure }
            throw LiveReadFailure.unconfirmed(.policy)
        }
    }
    private func inventory(_ api: TailnetAPI, _ reader: OAuthCredential, _ epoch: UUID) async throws -> [TailnetDevice] {
        try check(epoch)
        do {
            let result = try await api.devices(using: reader)
            try check(epoch)
            return result
        } catch {
            try check(epoch)
            if let failure = error as? LiveReadFailure, failure.resource == .inventory { throw failure }
            throw LiveReadFailure.unconfirmed(.inventory)
        }
    }
}

/// Endpoint allowlist is additional to the typed planner: even an internal
/// mistake cannot route a policy write or writer OAuth through this transport.
/// `sendWrite` on the underlying transport is the guarded task-resume primitive,
/// not permission to write; the wrapper permits only reads and validation.
struct LiveTagPreviewTransport: HTTPTransport {
    let tailnet: String
    let underlying: any HTTPTransport
    let validate: LiveTagPreview.SessionValidator

    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        guard let url = request.url, url.scheme == "https", url.host == "api.tailscale.com",
              url.port == nil, url.user == nil, url.password == nil, url.fragment == nil else {
            throw TailnetAPIError.invalidInput
        }
        let base = "/api/v2/tailnet/" + tailnet
        let allowed: Bool
        switch (request.httpMethod, url.path, url.query) {
        case ("POST", "/api/v2/oauth/token", nil):
            allowed = Self.readerTokenForm(request.httpBody)
        case ("GET", base + "/acl", nil), ("GET", base + "/devices", "fields=all"):
            allowed = request.httpBody == nil
        case ("POST", base + "/acl/validate", nil):
            allowed = request.httpBody != nil
        default: allowed = false
        }
        guard allowed else { throw TailnetAPIError.invalidInput }
        try await validate()
        let result = try await underlying.sendWrite(request, limit: limit, beforeDispatch: validate)
        try await validate()
        return result
    }

    private static func readerTokenForm(_ data: Data?) -> Bool {
        guard let data, let form = String(data: data, encoding: .utf8) else { return false }
        var fields: [String: String] = [:]
        for field in form.split(separator: "&", omittingEmptySubsequences: false) {
            let pair = field.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard pair.count == 2, let value = String(pair[1]).removingPercentEncoding,
                  fields.updateValue(value, forKey: String(pair[0])) == nil else { return false }
        }
        return Set(fields.keys) == ["grant_type", "client_id", "client_secret", "scope"]
            && fields["grant_type"] == "client_credentials"
            && (fields["scope"] == "policy_file:read devices:core:read devices:posture_attributes:read"
                || fields["scope"] == "devices:core:read")
    }

    @MainActor func sendWrite(_ request: URLRequest, limit: Int,
                              beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        throw TailnetAPIError.notDispatched
    }
}
