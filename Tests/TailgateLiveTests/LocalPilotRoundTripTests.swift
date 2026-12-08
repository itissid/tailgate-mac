import CryptoKit
import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

// Offline integration only: the controller, compiler, HTTP construction and response
// parsers are real. Only local approval/storage and the HTTP wire are substituted.
// Keep these private doubles in the test target, never in an executable target.
private enum PilotFixture {
    static let tailnet = "pilot.invalid"
    static let vm = "pilot-vm"
    static let source = "tag:pilot-client"
    static let target = "tag:workload-pilot-api"
    static let originalETag = "\"offline-policy-1\""
    static let storedETag = "\"offline-policy-2\""
    static let readerID = "offline-reader"
    static let writerID = "offline-writer"
    // Printable punctuation exercises the real form encoder, not real credentials.
    static let readerSecret = "offline-reader-only&+=/%"
    static let writerSecret = "offline-writer-only&+=/%"
    static let policyScope = "policy_file:read devices:core:read devices:posture_attributes:read"
    static let inventoryScope = "devices:core:read"
    static let writeScope = "policy_file devices:core:read devices:posture_attributes"
    static let base = Data(#"""
    {"acls":[],"ssh":[],"tagOwners":{"tag:pilot-client":["autogroup:admin"],"tag:old-service":["autogroup:admin"]},"grants":[{"src":["tag:pilot-client"],"dst":["tag:old-service"],"ip":["tcp:8443"]}],"tests":[{"src":"tag:pilot-client","proto":"tcp","accept":["tag:old-service:8443"],"deny":["tag:old-service:22","tag:old-service:80"]}]}
    """#.utf8)
    static let handoff = Data(#"""
    TAILGATE/1
    Allow the synthetic pilot client to reach the pilot API on TCP 443.

    {"version":1,"tag":"tag:workload-pilot-api","mode":"browser","vm":"pilot-vm","grants":[{"src":"tag:pilot-client","dst":"tag:workload-pilot-api","protocol":"tcp","ports":[443]}],"tests":[{"src":"tag:pilot-client","dst":"tag:workload-pilot-api","protocol":"tcp","allow":[443],"deny":[22,80]}]}
    """#.utf8)

    // Independent expected policy, not output obtained by calling Compiler again.
    // Existing grants/tests must survive and the only new edge is TCP 443 TO the tag.
    static func expectedCandidate() throws -> Data {
        let bytes = Data(#"""
        {"acls":[],"ssh":[],"tagOwners":{"tag:pilot-client":["autogroup:admin"],"tag:old-service":["autogroup:admin"],"tag:workload-pilot-api":["autogroup:admin"]},"grants":[{"src":["tag:pilot-client"],"dst":["tag:old-service"],"ip":["tcp:8443"]},{"src":["tag:pilot-client"],"dst":["tag:workload-pilot-api"],"ip":["tcp:443"]}],"tests":[{"src":"tag:pilot-client","proto":"tcp","accept":["tag:old-service:8443"],"deny":["tag:old-service:22","tag:old-service:80"]},{"src":"tag:pilot-client","proto":"tcp","accept":["tag:workload-pilot-api:443"],"deny":["tag:workload-pilot-api:22","tag:workload-pilot-api:80"]}]}
        """#.utf8)
        return try JSONSerialization.data(withJSONObject: JSONSerialization.jsonObject(with: bytes), options: [.sortedKeys, .withoutEscapingSlashes])
    }
    static func inventory(occupied: Bool = false) -> Data {
        // Both rows must parse, including an untagged node with omitted tags and a
        // bare node key. A conflict is deliberately placed in the second row.
        Data(#"""
        {"devices":[{"id":"offline-client","nodeId":"offline-client-node","nodeKey":"nodekey:\#(String(repeating: "b", count: 64))","authorized":true,"tags":["tag:pilot-client"],"name":"client.invalid","hostname":"offline-client"},{"id":"offline-vm","nodeId":"offline-vm-node","nodeKey":"\#(String(repeating: "a", count: 64))","authorized":true,\#(occupied ? "\"tags\":[\"tag:workload-pilot-api\"]," : "")"name":"vm.invalid","hostname":"pilot-vm"}]}
        """#.utf8)
    }
    static func sha(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
    static func policy(_ body: Data, etag: String) -> HTTPResult {
        HTTPResult(status: 200, headers: ["etag": etag, "content-type": "application/hujson; charset=utf-8"], body: body)
    }
}

private enum PilotFault: Error { case missing, denied, duplicate, blocked, unexpectedRequest }

@MainActor private final class PilotTrust: LocalTrust {
    private(set) var slots: [String: Data] = [:]
    private(set) var signed: [Data] = []
    private(set) var verified: [Data] = []
    private(set) var reservations: [UUID: Data] = [:]
    private(set) var outcomes: [UUID: String] = [:]
    private var unresolved: UUID?
    var decline = false
    func store(slot: String, value: Data) throws {
        if slot == "configuration", slots[slot] != nil { throw PilotFault.duplicate }
        slots[slot] = value
    }
    func load(slot: String) throws -> Data {
        guard let value = slots[slot] else { throw PilotFault.missing }; return value
    }
    func sign(message: Data, reason: String) async throws -> Data {
        signed.append(message)
        #expect(reason.contains(String(PilotFixture.sha(message).prefix(16))))
        if decline { throw PilotFault.denied }
        return Data("offline-signature-not-cryptographic".utf8)
    }
    func verify(message: Data, signature: Data) throws {
        guard signed.last == message, signature == Data("offline-signature-not-cryptographic".utf8) else { throw PilotFault.denied }
        verified.append(message)
    }
    func reserveIntent(id: UUID, digest: Data) throws {
        guard unresolved == nil, reservations[id] == nil,
              let message = verified.last, digest == Data(SHA256.hash(data: message)) else { throw PilotFault.blocked }
        reservations[id] = digest; unresolved = id
    }
    func finishIntent(id: UUID, outcome: String) throws {
        guard unresolved == id else { throw PilotFault.blocked }
        outcomes[id] = outcome
        if outcome == "applied" || outcome == "rejected" { unresolved = nil }
    }
    func assertNoUnresolvedIntents() throws {
        guard unresolved == nil else { throw PilotFault.blocked }
    }
    func unresolvedID() throws -> UUID? { unresolved }
    func unresolvedDigest() throws -> Data? { unresolved.flatMap { reservations[$0] } }
    func hasApplied(id: UUID, digest: Data) throws -> Bool {
        outcomes[id] == "applied" && reservations[id] == digest
    }
}

private struct PilotStep: Sendable {
    enum Response: Sendable { case fixed(HTTPResult), loseReply, storePolicy, storePolicyAndLoseReply, readStoredPolicy }
    let method: String
    let suffix: String
    let body: Data?
    let authorization: String?
    let contentType: String?
    let accept: String
    let etag: String?
    let write: Bool
    let response: Response
}

private actor PilotWire: HTTPTransport {
    private var steps: [PilotStep] = []
    private(set) var requests: [URLRequest] = []
    private(set) var storedPolicy = PilotFixture.base
    private(set) var writeCount = 0
    private(set) var validated: [Data] = []
    private(set) var readbacks: [Data] = []
    private var tokenNumber = 0
    var remaining: Int { steps.count }

    // Every operation needs a fresh OAuth exchange; no cached token can accidentally
    // make the readback pass using the writer's authorization or the POST response.
    func enqueue(method: String, suffix: String, scope: String, body: Data? = nil,
                 etag: String? = nil, writer: Bool = false, malformedToken: Bool = false,
                 response: PilotStep.Response) throws {
        tokenNumber += 1
        let token = "offline-token-\(tokenNumber)"
        let fields = ["grant_type": "client_credentials",
                      "client_id": writer ? PilotFixture.writerID : PilotFixture.readerID,
                      "client_secret": writer ? PilotFixture.writerSecret : PilotFixture.readerSecret,
                      "scope": scope]
        let order = ["grant_type", "client_id", "client_secret", "scope"]
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        let form = order.map { $0 + "=" + fields[$0]!.addingPercentEncoding(withAllowedCharacters: allowed)! }.joined(separator: "&")
        let tokenBody = try JSONSerialization.data(withJSONObject: ["access_token": malformedToken ? "offline\ntoken" : token,
                                                                   "token_type": "Bearer", "expires_in": 3600])
        steps.append(PilotStep(method: "POST", suffix: "oauth/token", body: Data(form.utf8), authorization: nil,
                               contentType: "application/x-www-form-urlencoded", accept: "application/json", etag: nil, write: false,
                               response: .fixed(HTTPResult(status: 200, headers: [:], body: tokenBody))))
        if malformedToken { return }
        steps.append(PilotStep(method: method, suffix: "tailnet/\(PilotFixture.tailnet)/" + suffix, body: body,
                               authorization: "Bearer " + token, contentType: body == nil ? nil : "application/hujson",
                               accept: suffix == "devices?fields=all" ? "application/json" : "application/hujson",
                               etag: etag, write: writer, response: response))
    }
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        try dispatch(request, limit: limit, write: false)
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        do { try beforeDispatch() } catch { throw TailnetAPIError.notDispatched }
        return try await dispatch(request, limit: limit, write: true)
    }
    private func dispatch(_ request: URLRequest, limit: Int, write: Bool) throws -> HTTPResult {
        requests.append(request)
        guard !steps.isEmpty else { Issue.record("Unexpected offline request"); throw PilotFault.unexpectedRequest }
        let step = steps.removeFirst()
        try #require(request.url?.absoluteString == "https://api.tailscale.com/api/v2/" + step.suffix)
        try #require(request.httpMethod == step.method)
        try #require(request.httpBody == step.body)
        try #require(request.value(forHTTPHeaderField: "Authorization") == step.authorization)
        try #require(request.value(forHTTPHeaderField: "Content-Type") == step.contentType)
        try #require(request.value(forHTTPHeaderField: "Accept") == step.accept)
        try #require(request.value(forHTTPHeaderField: "If-Match") == step.etag)
        try #require(write == step.write)
        try #require(limit == (step.suffix == "oauth/token" ? 16_384 : TailnetAPI.maxResponse))
        if step.suffix.hasSuffix("/acl/validate") { validated.append(try #require(request.httpBody)) }
        switch step.response {
        case .fixed(let response): return response
        case .loseReply: throw PilotFault.unexpectedRequest
        case .storePolicy, .storePolicyAndLoseReply:
            try #require(write && request.httpMethod == "POST")
            try #require(step.etag == PilotFixture.originalETag)
            storedPolicy = try #require(request.httpBody); writeCount += 1
            if case .storePolicyAndLoseReply = step.response { throw PilotFault.unexpectedRequest }
            return PilotFixture.policy(storedPolicy, etag: PilotFixture.storedETag)
        case .readStoredPolicy:
            try #require(!write && request.httpMethod == "GET")
            readbacks.append(storedPolicy)
            return PilotFixture.policy(storedPolicy, etag: PilotFixture.storedETag)
        }
    }
}

@MainActor struct LocalPilotRoundTripTests {
    private enum Path: CaseIterable { case applied, stalePolicy, occupiedInventory, declined, nonPrintableToken }

    @Test func actualControllerAndAPIRoundTripWithReadbackAndZeroWriteRejections() async throws {
        let candidate = try PilotFixture.expectedCandidate()
        for path in Path.allCases {
            let trust = PilotTrust(), wire = PilotWire()
            let controller = LiveController(trust: trust, makeAPI: { tailnet in
                #expect(tailnet == PilotFixture.tailnet)
                return try TailnetAPI(tailnet: tailnet, transport: wire)
            }, clock: { .now })
            try controller.configure(tailnet: PilotFixture.tailnet, vm: PilotFixture.vm, source: PilotFixture.source,
                                     readClientID: PilotFixture.readerID, readSecret: PilotFixture.readerSecret,
                                     writeClientID: PilotFixture.writerID, writeSecret: PilotFixture.writerSecret)
            #expect(await wire.requests.isEmpty)
            try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope,
                                   malformedToken: path == .nonPrintableToken,
                                   response: .fixed(PilotFixture.policy(PilotFixture.base, etag: PilotFixture.originalETag)))
            if path == .nonPrintableToken {
                // The real OAuth parser rejects decoded non-printable header material,
                // before any authenticated policy GET, approval, validation or write.
                await #expect(throws: LiveReadFailure(resource: .policy, phase: .oauth, cause: .invalidResponse)) { try await controller.prepare(handoff: PilotFixture.handoff) }
                #expect(await wire.requests.count == 1)
                #expect(await wire.remaining == 0); #expect(await wire.writeCount == 0)
                #expect(await wire.storedPolicy == PilotFixture.base)
                #expect(trust.signed.isEmpty); #expect(trust.reservations.isEmpty)
                continue
            }
            try await wire.enqueue(method: "GET", suffix: "devices?fields=all", scope: PilotFixture.inventoryScope,
                                   response: .fixed(HTTPResult(status: 200, headers: [:], body: PilotFixture.inventory())))
            try await wire.enqueue(method: "POST", suffix: "acl/validate", scope: PilotFixture.policyScope, body: candidate,
                                   response: .fixed(HTTPResult(status: 200, headers: [:], body: Data(#"{"message":"","data":[]}"#.utf8))))
            let review = try await controller.prepare(handoff: PilotFixture.handoff)
            #expect(await wire.validated == [candidate])
            #expect(await wire.requests.count == 6); #expect(await wire.writeCount == 0)
            #expect(trust.signed.isEmpty)
            #expect(review.text.hasSuffix("Exact UTF-8 request body follows:\n" + String(decoding: candidate, as: UTF8.self)))
            #expect(review.text.contains("If-Match: " + PilotFixture.originalETag))
            #expect(review.text.contains("Request body SHA-256: " + PilotFixture.sha(candidate)))
            #expect(review.text.contains("Existing policy SHA-256: " + PilotFixture.sha(PilotFixture.base)))
            #expect(review.fingerprint == PilotFixture.sha(Data(review.text.utf8)))
            #expect(!review.text.contains("nodekey:"))
            #expect(!review.text.contains(PilotFixture.readerSecret)); #expect(!review.text.contains(PilotFixture.writerSecret))

            if path == .declined {
                trust.decline = true
                await #expect(throws: LiveFailure.signature) { try await controller.execute(review) }
            } else {
                try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope,
                                       response: .fixed(PilotFixture.policy(PilotFixture.base, etag: path == .stalePolicy ? "\"offline-external-change\"" : PilotFixture.originalETag)))
                try await wire.enqueue(method: "GET", suffix: "devices?fields=all", scope: PilotFixture.inventoryScope,
                                       response: .fixed(HTTPResult(status: 200, headers: [:], body: PilotFixture.inventory(occupied: path == .occupiedInventory))))
                if path == .applied {
                    try await wire.enqueue(method: "POST", suffix: "acl", scope: PilotFixture.writeScope, body: candidate,
                                           etag: PilotFixture.originalETag, writer: true, response: .storePolicy)
                    try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope, response: .readStoredPolicy)
                    #expect(try await controller.execute(review).contains("No key was issued"))
                } else {
                    await #expect(throws: LiveFailure.stale) { try await controller.execute(review) }
                }
            }
            #expect(trust.signed == [Data(review.text.utf8)])
            #expect(trust.verified == (path == .declined ? [] : trust.signed))
            // Every approval, including a stale or declined one, is consumed.
            let beforeReplay = await wire.requests.count
            await #expect(throws: LiveFailure.obsolete) { try await controller.execute(review) }
            #expect(await wire.requests.count == beforeReplay)

            if path == .applied {
                #expect(trust.reservations[review.id] == Data(SHA256.hash(data: Data(review.text.utf8))))
                #expect(trust.outcomes[review.id] == "applied")
                try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope, response: .readStoredPolicy)
                #expect(try await controller.reconcile() == "Current policy matches the candidate. No outstanding write lock. No changes made.")
                #expect(await wire.readbacks == [candidate, candidate])
                #expect(await wire.storedPolicy == candidate); #expect(await wire.writeCount == 1)
                #expect(await wire.requests.count == 16)
                // Reconciliation made no new approval or write journal entry.
                #expect(trust.signed.count == 1); #expect(trust.reservations.count == 1)
            } else {
                #expect(await wire.writeCount == 0); #expect(await wire.storedPolicy == PilotFixture.base)
                #expect(trust.reservations.isEmpty); #expect(trust.slots["receipt"] == nil)
                #expect(await wire.requests.count == (path == .declined ? 6 : 10))
            }
            #expect(await wire.remaining == 0)
            let requests = await wire.requests
            let mutations = requests.filter { $0.httpMethod != "GET" && $0.url?.path != "/api/v2/oauth/token" && $0.url?.path.hasSuffix("/acl/validate") != true }
            #expect(mutations.count == (path == .applied ? 1 : 0))
            #expect(mutations.allSatisfy { $0.httpMethod == "POST" && $0.url?.path == "/api/v2/tailnet/pilot.invalid/acl" && $0.httpBody == candidate })
            #expect(!requests.contains { $0.url?.path.contains("/keys") == true || ($0.httpMethod != "GET" && $0.url?.path.contains("/devices") == true) })
        }
    }
    private enum ReadbackFailure: CaseIterable {
        case denied, differentBody, differentVersion, priorVersion, weakETag, malformedBody, lostReadReply, lostWriteReply
    }

    @Test func independentReaderFailureIsUnknownAndNeverRepeatsThePolicyPOST() async throws {
        let candidate = try PilotFixture.expectedCandidate()
        for failure in ReadbackFailure.allCases {
            let trust = PilotTrust(), wire = PilotWire()
            func controller() -> LiveController {
                LiveController(trust: trust, makeAPI: { try TailnetAPI(tailnet: $0, transport: wire) }, clock: { .now })
            }
            let c = controller()
            try c.configure(tailnet: PilotFixture.tailnet, vm: PilotFixture.vm, source: PilotFixture.source,
                            readClientID: PilotFixture.readerID, readSecret: PilotFixture.readerSecret,
                            writeClientID: PilotFixture.writerID, writeSecret: PilotFixture.writerSecret)
            try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope,
                                   response: .fixed(PilotFixture.policy(PilotFixture.base, etag: PilotFixture.originalETag)))
            try await wire.enqueue(method: "GET", suffix: "devices?fields=all", scope: PilotFixture.inventoryScope,
                                   response: .fixed(HTTPResult(status: 200, headers: [:], body: PilotFixture.inventory())))
            try await wire.enqueue(method: "POST", suffix: "acl/validate", scope: PilotFixture.policyScope, body: candidate,
                                   response: .fixed(HTTPResult(status: 200, headers: [:], body: Data())))
            let review = try await c.prepare(handoff: PilotFixture.handoff)
            try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope,
                                   response: .fixed(PilotFixture.policy(PilotFixture.base, etag: PilotFixture.originalETag)))
            try await wire.enqueue(method: "GET", suffix: "devices?fields=all", scope: PilotFixture.inventoryScope,
                                   response: .fixed(HTTPResult(status: 200, headers: [:], body: PilotFixture.inventory())))
            try await wire.enqueue(method: "POST", suffix: "acl", scope: PilotFixture.writeScope, body: candidate,
                                   etag: PilotFixture.originalETag, writer: true,
                                   response: failure == .lostWriteReply ? .storePolicyAndLoseReply : .storePolicy)
            if failure != .lostWriteReply {
                let result: PilotStep.Response
                switch failure {
                case .denied: result = .fixed(HTTPResult(status: 403, headers: [:], body: Data("private-server-diagnostic".utf8)))
                case .differentBody: result = .fixed(PilotFixture.policy(PilotFixture.base, etag: PilotFixture.storedETag))
                case .differentVersion: result = .fixed(PilotFixture.policy(candidate, etag: "\"offline-policy-3\""))
                case .priorVersion: result = .fixed(PilotFixture.policy(candidate, etag: PilotFixture.originalETag))
                case .weakETag: result = .fixed(PilotFixture.policy(candidate, etag: "W/" + PilotFixture.storedETag))
                case .malformedBody: result = .fixed(PilotFixture.policy(Data("not-a-policy".utf8), etag: PilotFixture.storedETag))
                case .lostReadReply: result = .loseReply
                case .lostWriteReply: throw PilotFault.unexpectedRequest
                }
                try await wire.enqueue(method: "GET", suffix: "acl", scope: PilotFixture.policyScope, response: result)
            }
            await #expect(throws: LiveFailure.unknown) { try await c.execute(review) }
            #expect(await wire.storedPolicy == candidate)
            #expect(await wire.writeCount == 1)
            #expect(await wire.remaining == 0)
            #expect(trust.outcomes[review.id] == "unknown")
            #expect(try trust.unresolvedID() == review.id)
            let receiptData = try #require(trust.slots["receipt"])
            let receipt = try #require(JSONSerialization.jsonObject(with: receiptData) as? [String: Any])
            #expect(receipt["candidateHash"] as? String == PilotFixture.sha(candidate))
            #expect(receipt["appliedAt"] == nil && receipt["readbackETag"] == nil)
            #expect((receipt["postAcknowledgedAt"] != nil) == (failure != .lostWriteReply))
            #expect(!String(decoding: receiptData, as: UTF8.self).contains(PilotFixture.readerSecret))
            #expect(!String(decoding: receiptData, as: UTF8.self).contains(PilotFixture.writerSecret))
            let count = await wire.requests.count
            await #expect(throws: LiveFailure.obsolete) { try await c.execute(review) }
            await #expect(throws: LiveFailure.blocked) { try await controller().prepare(handoff: PilotFixture.handoff) }
            #expect(await wire.requests.count == count)
            // PilotWire independently checks every token body, reader scope and
            // authorization header; the writer token is used for the one POST only.
            #expect(count == (failure == .lostWriteReply ? 12 : 14))
            let posts = await wire.requests.filter { $0.httpMethod == "POST" && $0.url?.path.hasSuffix("/acl") == true }
            #expect(posts.count == 1)
            #expect(posts.first?.httpBody == candidate)
            #expect(posts.first?.value(forHTTPHeaderField: "If-Match") == PilotFixture.originalETag)
        }
    }

}
