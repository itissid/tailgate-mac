import Foundation

/// Closed transport diagnostics. Never carry arbitrary Error descriptions, record
/// names, request bytes, tokens, URL strings, or signing/Keychain internals.
public enum HelperXPCFailure: String, Error, LocalizedError, Codable, Sendable {
    case untrusted, staleGeneration, invalidMessage, oversized, busy, unavailable, cancelled, rejected
    public var errorDescription: String? {
        switch self {
        case .untrusted: return "The installed Tailgate peer could not be verified."
        case .staleGeneration: return "Tailgate was updated or this session ended. Open a new trusted session."
        case .invalidMessage: return "The local request or reply did not match the supported protocol."
        case .oversized: return "The local request or reply exceeded its size limit."
        case .busy: return "Another local operation is in progress."
        case .unavailable: return "The local authority did not complete the request. No automatic retry was made."
        case .cancelled: return "The local session was cancelled. An already dispatched write cannot be assumed undone."
        case .rejected: return "The local authority rejected this request."
        }
    }
}

/// Only operations supported by the signed operator UI. No generic HTTP, signing,
/// record-read, credential-export, process execution or agent-facing operation.
public enum HelperXPCOperation: String, Codable, CaseIterable, Sendable {
    case status, configure, example, prepareProposal, prepareHandoff, approvePolicy, discard, reconcile
    case configureLookup, prepareLookup, approveLookup, close, checkPolicyRead
}

public struct HelperXPCRequest: Codable, Sendable, CustomStringConvertible, CustomReflectable {
    public let version: Int
    public let id: UUID
    public let generation: String
    public let operation: HelperXPCOperation
    public let payload: Data

    public init(id: UUID = UUID(), generation: String, operation: HelperXPCOperation, payload: Data = Data()) {
        version = 1; self.id = id; self.generation = generation; self.operation = operation; self.payload = payload
    }
    public var description: String { "Tailgate local request [payload redacted]" }
    public var customMirror: Mirror { Mirror(self, children: ["payload": "<redacted>"]) }
}

struct HelperXPCReply: Codable, Sendable {
    let version: Int
    let id: UUID
    let generation: String
    let operation: HelperXPCOperation
    let payload: Data
    let failure: HelperXPCFailure?

    init(request: HelperXPCRequest, payload: Data = Data(), failure: HelperXPCFailure? = nil) {
        version = 1; id = request.id; generation = request.generation; operation = request.operation
        self.payload = payload; self.failure = failure
    }
}

/// A canonical closed envelope avoids JSONDecoder's duplicate/unknown-key and
/// escaped-alias acceptance. Both ends use exactly this encoder. Operation-specific
/// payload schemas belong to the handler; they must be validated before authority
/// is exercised. The outer size is checked BEFORE decoding base64 or JSON.
enum HelperXPCCodec {
    static let maximumRequestBytes = 65_536
    static let maximumReplyBytes = 2_097_152
    static let maximumRequestPayload = 45_000
    static let maximumReplyPayload = 1_500_000

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }
    static func encode(_ request: HelperXPCRequest) throws -> Data {
        guard request.version == 1, HelperXPCSnapshot.validGeneration(request.generation) else { throw HelperXPCFailure.invalidMessage }
        guard request.payload.count <= maximumRequestPayload else { throw HelperXPCFailure.oversized }
        let data = try encoder().encode(request)
        guard data.count <= maximumRequestBytes else { throw HelperXPCFailure.oversized }
        return data
    }
    static func request(_ data: Data) throws -> HelperXPCRequest {
        guard !data.isEmpty else { throw HelperXPCFailure.invalidMessage }
        guard data.count <= maximumRequestBytes else { throw HelperXPCFailure.oversized }
        do {
            let request = try JSONDecoder().decode(HelperXPCRequest.self, from: data)
            guard try encode(request) == data else { throw HelperXPCFailure.invalidMessage }
            return request
        } catch let failure as HelperXPCFailure { throw failure }
        catch { throw HelperXPCFailure.invalidMessage }
    }
    static func encode(_ reply: HelperXPCReply) throws -> Data {
        guard reply.version == 1, HelperXPCSnapshot.validGeneration(reply.generation), reply.failure == nil || reply.payload.isEmpty else { throw HelperXPCFailure.invalidMessage }
        guard reply.payload.count <= maximumReplyPayload else { throw HelperXPCFailure.oversized }
        let data = try encoder().encode(reply)
        guard data.count <= maximumReplyBytes else { throw HelperXPCFailure.oversized }
        return data
    }
    static func reply(_ data: Data, to request: HelperXPCRequest) throws -> HelperXPCReply {
        guard !data.isEmpty else { throw HelperXPCFailure.invalidMessage }
        guard data.count <= maximumReplyBytes else { throw HelperXPCFailure.oversized }
        do {
            let reply = try JSONDecoder().decode(HelperXPCReply.self, from: data)
            guard reply.id == request.id, reply.generation == request.generation, reply.operation == request.operation,
                  try encode(reply) == data else { throw HelperXPCFailure.invalidMessage }
            return reply
        } catch let failure as HelperXPCFailure { throw failure }
        catch { throw HelperXPCFailure.invalidMessage }
    }
}

@objc protocol HelperXPCWire {
    func exchange(_ request: Data, withReply reply: @escaping (Data) -> Void)
}
