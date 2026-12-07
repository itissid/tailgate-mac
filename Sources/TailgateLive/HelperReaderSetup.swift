import Foundation
import Security

/// Only closed diagnostics for the mutually authenticated operator UI. No field
/// can contain an underlying Error, URL, credential, response or record name.
public struct HelperReaderFailure: Error, Codable, Equatable, Sendable, LocalizedError {
    public enum Step: String, Codable, Sendable {
        case validation, storeRead, storeCreate, storeVerify, readerOAuth, policyGET, policyResponse, readerUnconfirmed
    }
    public enum Reason: String, Codable, Sendable {
        case invalidTailnet, invalidProposalLabel, invalidSourceTag
        case readIDLength, readIDCharacters, readSecretLength, readSecretCharacters
        case writeIDLength, writeIDCharacters, writeSecretLength, writeSecretCharacters, sameIDs, sameSecrets
        case notConfigured, alreadyConfigured, partialConfiguration, accessDenied, storeUnavailable, saveUnconfirmed
        case invalidCredentialInput, requestUnavailable, invalidResponse, httpRejected, unconfirmed
    }
    public enum HTTPStatus: Int, Codable, Sendable {
        case partialContent = 206, badRequest = 400, unauthorized = 401, forbidden = 403, notFound = 404
        case methodNotAllowed = 405, timeout = 408, conflict = 409, preconditionFailed = 412
        case tooLarge = 413, unsupportedMedia = 415, unprocessable = 422, throttled = 429
        case serverError = 500, badGateway = 502, unavailable = 503, gatewayTimeout = 504
    }
    public let step: Step
    public let reason: Reason
    public let storeDiagnostic: HelperReaderStoreDiagnostic?
    public let httpStatus: HTTPStatus?

    init(step: Step, reason: Reason, storeDiagnostic: HelperReaderStoreDiagnostic? = nil, httpStatus: HTTPStatus? = nil) {
        self.step = step; self.reason = reason; self.storeDiagnostic = storeDiagnostic; self.httpStatus = httpStatus
    }
    public var errorDescription: String? {
        let detail: String
        switch reason {
        case .invalidTailnet: detail = LiveFailure.setupTailnet.rawValue
        case .invalidProposalLabel: detail = LiveFailure.setupVM.rawValue
        case .invalidSourceTag: detail = LiveFailure.setupSource.rawValue
        case .readIDLength: detail = LiveFailure.setupReadIDLength.rawValue
        case .readIDCharacters: detail = LiveFailure.setupReadIDCharacters.rawValue
        case .readSecretLength: detail = LiveFailure.setupReadSecretLength.rawValue
        case .readSecretCharacters: detail = LiveFailure.setupReadSecretCharacters.rawValue
        case .writeIDLength: detail = LiveFailure.setupWriteIDLength.rawValue
        case .writeIDCharacters: detail = LiveFailure.setupWriteIDCharacters.rawValue
        case .writeSecretLength: detail = LiveFailure.setupWriteSecretLength.rawValue
        case .writeSecretCharacters: detail = LiveFailure.setupWriteSecretCharacters.rawValue
        case .sameIDs: detail = LiveFailure.setupSameIDs.rawValue
        case .sameSecrets: detail = LiveFailure.setupSameSecrets.rawValue
        case .notConfigured: detail = "Fresh helper setup has not been saved. No network request was made."
        case .alreadyConfigured: detail = "Helper setup already exists. This form cannot overwrite it."
        case .partialConfiguration: detail = "Helper setup is incomplete or invalid. It was not replaced or repaired."
        case .accessDenied:
            detail = step == .storeCreate
                ? "Keychain rejected setup creation or required interaction. This request did not create a setup record."
                : "Protected-store access was denied or required interaction. Missing setup is not established."
        case .storeUnavailable: detail = "Protected-store access was not confirmed. Missing setup is not established."
        case .saveUnconfirmed: detail = "Helper setup save was not confirmed; the immutable slot may already exist. Check saved setup before trying again."
        case .invalidCredentialInput: detail = "The reader credential is outside supported input bounds."
        case .requestUnavailable: detail = "The reader request did not complete. This does not establish credential rejection."
        case .invalidResponse: detail = "The reader response was unsafe, unsupported, or incomplete and was not accepted."
        case .httpRejected: detail = "Tailscale did not accept the reader request" + (httpStatus.map { " (HTTP \($0.rawValue))" } ?? "") + "."
        case .unconfirmed: detail = "The reader failure could not be classified safely."
        }
        return "Helper \(step.rawValue): " + detail
            + (storeDiagnostic.map { " Diagnostic: " + $0.text + "." } ?? "")
            + " No policy write was attempted. No automatic retry was made."
    }

    static func validation(_ error: Error) -> Self {
        let reason: Reason
        switch error as? LiveFailure {
        case .setupTailnet?: reason = .invalidTailnet
        case .setupVM?: reason = .invalidProposalLabel
        case .setupSource?: reason = .invalidSourceTag
        case .setupReadIDLength?: reason = .readIDLength
        case .setupReadIDCharacters?: reason = .readIDCharacters
        case .setupReadSecretLength?: reason = .readSecretLength
        case .setupReadSecretCharacters?: reason = .readSecretCharacters
        case .setupWriteIDLength?: reason = .writeIDLength
        case .setupWriteIDCharacters?: reason = .writeIDCharacters
        case .setupWriteSecretLength?: reason = .writeSecretLength
        case .setupWriteSecretCharacters?: reason = .writeSecretCharacters
        case .setupSameIDs?: reason = .sameIDs
        case .setupSameSecrets?: reason = .sameSecrets
        default: reason = .unconfirmed
        }
        return .init(step: .validation, reason: reason)
    }
    static func read(_ error: Error) -> Self {
        guard let failure = error as? LiveReadFailure, failure.resource == .policy else {
            return .init(step: .readerUnconfirmed, reason: .unconfirmed)
        }
        let step: Step
        switch failure.phase {
        case .oauth: step = .readerOAuth
        case .get: step = .policyGET
        case .response: step = .policyResponse
        case .unconfirmed: step = .readerUnconfirmed
        }
        switch failure.cause {
        case .invalidCredentialInput: return .init(step: step, reason: .invalidCredentialInput)
        case .unavailable: return .init(step: step, reason: .requestUnavailable)
        case .invalidResponse: return .init(step: step, reason: .invalidResponse)
        case .http(let status): return .init(step: step, reason: .httpRejected, httpStatus: status.flatMap { HTTPStatus(rawValue: $0.rawValue) })
        case .unconfirmed: return .init(step: step, reason: .unconfirmed)
        }
    }
}

/// A narrowly allowlisted diagnostic, not an arbitrary String error channel.
/// The decoder independently rejects anything other than existing fixed store
/// stages, known Security statuses and fixed ACL invariant labels.
public struct HelperReaderStoreDiagnostic: Codable, Equatable, Sendable {
    public let text: String
    init(_ diagnostic: PilotStoreDiagnostic) { text = diagnostic.suffix }
    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let text = try container.decode(String.self)
        let pieces = text.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        let codes = ["unconfirmed", "other"] + [errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired,
            errSecNotAvailable, errSecInvalidKeychain, errSecNoSuchKeychain, errSecParam, errSecItemNotFound,
            errSecDuplicateItem, errSecMissingEntitlement, errSecUserCanceled].map(String.init)
        guard (2...3).contains(pieces.count), PilotStoreDiagnostic.Stage(rawValue: pieces[0]) != nil,
              codes.contains(pieces[1]), pieces.count == 2 || PilotStoreDiagnostic.ACLFailure(rawValue: pieces[2]) != nil else {
            throw HelperXPCFailure.invalidMessage
        }
        self.text = text
    }
    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer(); try container.encode(text)
    }
}

public enum HelperReaderSetupOutcome: Codable, Equatable, Sendable {
    case saved
    case failed(HelperReaderFailure)
}
public enum HelperPolicyReadOutcome: Codable, Equatable, Sendable {
    /// Confirms only a successful reader GET with a supported response/ETag.
    /// No response bytes, digest, URL, metadata or inventory cross XPC.
    case policyReadable
    case failed(HelperReaderFailure)
}

/// Deliberately no replace/delete, authority journal or key methods.
@MainActor protocol HelperReaderSetupStorage {
    func get(_ slot: String) throws -> Data
    func add(_ slot: String, _ value: Data) throws
}
extension PilotItems: HelperReaderSetupStorage {}

/// One create-only atomic record. No migration, old-store probing, journal reset,
/// biometric enrollment or writer credential object is involved in this path.
@MainActor final class HelperReaderSetup {
    static let slot = "reader-setup-v1"
    private struct Record: Codable { let version: Int; let setup: HelperSetupPayload }
    private let items: any HelperReaderSetupStorage
    init(items: any HelperReaderSetupStorage) { self.items = items }

    private func storeFailure(_ error: Error, step: HelperReaderFailure.Step) -> HelperReaderFailure {
        let diagnostic = (items as? any PilotStoreDiagnosticProviding)?.savedSetupStoreDiagnostic
        return .init(step: step, reason: diagnostic?.accessWasDenied == true ? .accessDenied : .storeUnavailable,
                     storeDiagnostic: diagnostic.map(HelperReaderStoreDiagnostic.init))
    }
    func load() throws -> HelperSetupPayload {
        let bytes: Data
        do { bytes = try items.get(Self.slot) }
        catch {
            let diagnostic = (items as? any PilotStoreDiagnosticProviding)?.savedSetupStoreDiagnostic
            // SecItemCopyMatching's exact absent-item result is the only real
            // store admission. A missing Keychain or a vanished item during its
            // data read is unavailable, never permission to create setup.
            if (error as? MacTrustError) == .missing,
               diagnostic == nil || diagnostic?.suffix == "item-find:\(errSecItemNotFound)" {
                throw HelperReaderFailure(step: .storeRead, reason: .notConfigured)
            }
            throw storeFailure(error, step: .storeRead)
        }
        do {
            guard (1...HelperOperationPayloadCodec.maximumSetupBytes).contains(bytes.count) else { throw HelperXPCFailure.invalidMessage }
            let record = try JSONDecoder().decode(Record.self, from: bytes)
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            guard record.version == 1, try encoder.encode(record) == bytes else { throw HelperXPCFailure.invalidMessage }
            try record.setup.validateFields()
            return record.setup
        } catch { throw HelperReaderFailure(step: .storeRead, reason: .partialConfiguration) }
    }
    func status() -> HelperOperationOutput {
        do { _ = try load(); return .status(.configured) }
        catch let failure as HelperReaderFailure where failure.reason == .notConfigured { return .status(.notConfigured) }
        catch let failure as HelperReaderFailure { return .statusFailure(failure) }
        catch { return .statusFailure(.init(step: .storeRead, reason: .storeUnavailable)) }
    }
    func save(_ setup: HelperSetupPayload, validate: () throws -> Void) throws -> HelperReaderSetupOutcome {
        do { try setup.validateFields() }
        catch { return .failed(.validation(error)) }
        try validate()
        do {
            _ = try load()
            return .failed(.init(step: .storeCreate, reason: .alreadyConfigured))
        } catch let failure as HelperReaderFailure where failure.reason == .notConfigured {
            // Only confirmed absence admits atomic create. Partial/denied is not absence.
        } catch let failure as HelperReaderFailure { return .failed(failure) }
        let bytes: Data
        do {
            let encoder = JSONEncoder(); encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            bytes = try encoder.encode(Record(version: 1, setup: setup))
        } catch { return .failed(.init(step: .validation, reason: .unconfirmed)) }
        try validate() // Immediately before the sole protected mutation.
        do { try items.add(Self.slot, bytes) }
        catch MacTrustError.replay { return .failed(.init(step: .storeCreate, reason: .alreadyConfigured)) }
        catch {
            let failure = storeFailure(error, step: .storeCreate)
            // Only the exact SecItemAdd rejection establishes that this request
            // did not create the item. The same status after add (ACL/filesystem
            // verification) must retain uncertainty, without another store call.
            if (items as? any PilotStoreDiagnosticProviding)?.savedSetupStoreDiagnostic.itemAddWasDenied == true {
                return .failed(failure)
            }
            return .failed(.init(step: .storeCreate, reason: .saveUnconfirmed, storeDiagnostic: failure.storeDiagnostic))
        }
        try validate() // Revocation after a durable add never deletes/repairs it.
        do {
            guard try load() == setup else { return .failed(.init(step: .storeVerify, reason: .partialConfiguration)) }
        } catch let failure as HelperReaderFailure {
            return .failed(.init(step: .storeVerify, reason: .saveUnconfirmed, storeDiagnostic: failure.storeDiagnostic))
        }
        try validate()
        return .saved
    }
}

/// Restricts even internal transport to reader OAuth and the single policy GET.
/// The guarded task primitive checks session immediately before resume, not just
/// before token acquisition; revocation cannot launch the subsequent GET.
struct HelperReaderTransport: HTTPTransport {
    let underlying: any HTTPTransport
    let validate: @MainActor @Sendable () throws -> Void
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        let policySegments = request.url?.path.split(separator: "/").map(String.init) ?? []
        guard let url = request.url, url.scheme == "https", url.host == "api.tailscale.com",
              url.port == nil, url.user == nil, url.password == nil, url.query == nil, url.fragment == nil,
              (request.httpMethod == "POST" && url.path == "/api/v2/oauth/token") ||
              (request.httpMethod == "GET" && request.httpBody == nil && policySegments.count == 5 &&
               Array(policySegments.prefix(3)) == ["api", "v2", "tailnet"] && policySegments.last == "acl") else {
            throw HelperXPCFailure.rejected
        }
        try await validate()
        let result = try await underlying.sendWrite(request, limit: limit, beforeDispatch: validate)
        try await validate()
        return result
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        throw HelperXPCFailure.rejected // No policy write dispatch capability.
    }
}

/// Per authenticated connection, with no controller, key factory or write backend.
@MainActor final class HelperReaderAuthorityHandler: HelperXPCHandling {
    typealias ReadPolicy = (String, OAuthCredential, @escaping @MainActor @Sendable () throws -> Void) async throws -> Void
    private let snapshot: HelperXPCSnapshot
    private let source: HelperXPCSnapshotSource
    private let setup: HelperReaderSetup
    private let readPolicy: ReadPolicy
    private var boundSession: UUID?
    private var invalidated = false
    private var busy = false

    init(snapshot: HelperXPCSnapshot, source: @escaping HelperXPCSnapshotSource,
         setup: HelperReaderSetup, readPolicy: @escaping ReadPolicy) {
        self.snapshot = snapshot; self.source = source; self.setup = setup; self.readPolicy = readPolicy
    }
    private func assertCurrent(_ context: HelperXPCContext) throws {
        do {
            guard !invalidated, !Task.isCancelled, context.generation == snapshot.generation,
                  boundSession == nil || boundSession == context.sessionID else { throw HelperXPCFailure.staleGeneration }
            try context.assertCurrent()
            guard try source() == snapshot else { throw HelperXPCFailure.staleGeneration }
        } catch { connectionInvalidated(); throw HelperXPCFailure.staleGeneration }
    }
    func handle(_ request: HelperXPCRequest, context: HelperXPCContext) async throws -> Data {
        try assertCurrent(context)
        guard request.version == 1, request.generation == snapshot.generation else {
            connectionInvalidated(); throw HelperXPCFailure.staleGeneration
        }
        boundSession = context.sessionID
        // Deny before payload decoding or any saved setup read. No seeded old
        // authority/receipt/journal state can expand this allowlist.
        guard [.status, .configure, .checkPolicyRead, .discard, .close].contains(request.operation) else { throw HelperXPCFailure.rejected }
        guard !busy else { throw HelperXPCFailure.busy }
        busy = true
        defer { busy = false }
        let output: HelperOperationOutput
        if request.operation == .configure {
            let fields: HelperSetupPayload
            do { fields = try HelperOperationPayloadCodec.decodeReaderSetup(request.payload) }
            catch let failure as HelperXPCFailure { throw failure } // Malformed grammar, not field validation.
            catch { return try HelperOperationPayloadCodec.encodeOutput(.setup(.failed(.validation(error))), for: .configure) }
            output = .setup(try setup.save(fields, validate: { try self.assertCurrent(context) }))
        } else {
            _ = try HelperOperationPayloadCodec.decodeInput(request.payload, for: request.operation)
            switch request.operation {
            case .status: output = setup.status()
            case .checkPolicyRead:
                do {
                    let fields = try setup.load()
                    try assertCurrent(context)
                    let credential = OAuthCredential(clientID: fields.readClientID, secret: fields.readSecret)
                    try await readPolicy(fields.tailnet, credential, { [weak self] in
                        guard let self else { throw HelperXPCFailure.staleGeneration }
                        try self.assertCurrent(context)
                    })
                    try assertCurrent(context)
                    output = .policyRead(.policyReadable)
                } catch {
                    try assertCurrent(context) // Never convert revoked sessions into a successful diagnostic.
                    output = .policyRead(.failed((error as? HelperReaderFailure) ?? .read(error)))
                }
            case .discard: output = .none
            case .close:
                connectionInvalidated()
                return try HelperOperationPayloadCodec.encodeOutput(.none, for: .close)
            default: throw HelperXPCFailure.rejected
            }
        }
        try assertCurrent(context)
        return try HelperOperationPayloadCodec.encodeOutput(output, for: request.operation)
    }
    func connectionInvalidated() { invalidated = true; boundSession = nil }
}
