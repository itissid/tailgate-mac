import CryptoKit
import Foundation
import Security
import Testing
@testable import TailgateLive

// Synthetic public certificate only. Its disposable private key was deleted when
// this fixture was generated. No certificate import, Keychain, app or XPC service.
private enum PeerFixture {
    static let certificate = Data(base64Encoded: "MIIDIzCCAgugAwIBAgIUYwcYZOORS1M7DJm10HL6iqqVKhQwDQYJKoZIhvcNAQELBQAwJzElMCMGA1UEAwwcVGFpbGdhdGUgU3ludGhldGljIFBlZXIgVGVzdDAeFw0yNjEyMDcxODI1NTNaFw0yNjEyMDgxODI1NTNaMCcxJTAjBgNVBAMMHFRhaWxnYXRlIFN5bnRoZXRpYyBQZWVyIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC2FohgpkAVDH7r0Yp1zIiexRuaHYCufjQphZZFpR3nyuoVQOHfJQQzY1wVXkwf1hT6Ax7ebBMZwTy2HO4RUEEVj0AYy7bYG1bBlX7ZQ5W7vQnWitC7mFN4WuQSBvs1d7zXlp812KcZ+ZcA6iTSv41phAkWCKUvqU/hJi6vp4TlRLjFYwl1DZURn6jcW8i+J672J4ayxwVWst/WP1uBQIXs6dbLBblSAJnErmQ/lntulH9BtirMnunm+5uoGXlIW3YXbWhIbyZSM8e59kvdNm84N8p9wJjoslgBDfoDnzPtDPvJTqvcTzjcq8bxOwk1pGD8Y1geg8zhcSBhNtapIZO5AgMBAAGjRzBFMB0GA1UdDgQWBBQatWyYtW26hx9bP5+YE9o24c5MSTAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMDMA0GCSqGSIb3DQEBCwUAA4IBAQA+rDmpeBSB9I7iO14gaO0/XBMkY0ImKk34qeWAqVb61BesqzDLzgJ0fMzOdo+t1BZOnqbHlsTRndCPSl85GT8EPeEEHza0yLhtuv3lcsQX65bwEnO+EgZOAI6u8sag2mhbuU4cwLrOCqO2JIuK390n8AqFfZtU0bVlDJT4py6krWYF42kwcLVWfDEHWAEUlxi7MDvBhHCBsTd8ejXoPqlzJEN50+M+NnScLQIn0ZshjtWoiyujy8yNS4QMil5iiE5H/FU1j0veRcEe9N3ewQSaEsBKb43BVPw6vY4Gk8Jp+qFG3tOZkQ6N8hT4TDg3e2Sf+dCqaL/HXTzGqnuonPq3")!
    static let digest = SHA256.hash(data: certificate).map { String(format: "%02x", $0) }.joined()
    static func pin(_ role: HelperXPCPin.Role, byte: String = "a") throws -> HelperXPCPin {
        try .init(role: role, certificateDER: certificate, certificateSHA256: digest, cdhash: String(repeating: byte, count: 40))
    }
    static func snapshot(_ generation: String = "00000000000000000001", uiByte: String = "a") throws -> HelperXPCSnapshot {
        try .init(generation: generation, ui: pin(.ui, byte: uiByte), authority: pin(.authority, byte: "b"))
    }
}
private final class PeerSnapshot: @unchecked Sendable {
    private let lock = NSLock()
    private var snapshot: HelperXPCSnapshot?
    init(_ snapshot: HelperXPCSnapshot?) { self.snapshot = snapshot }
    func set(_ snapshot: HelperXPCSnapshot?) { lock.lock(); self.snapshot = snapshot; lock.unlock() }
    func read() throws -> HelperXPCSnapshot {
        lock.lock(); defer { lock.unlock() }
        guard let snapshot else { throw HelperXPCFailure.untrusted }; return snapshot
    }
}
private struct PrivatePeerError: Error, CustomStringConvertible {
    var description: String { "synthetic-private-value-must-not-escape" }
}
@MainActor private final class PeerHandler: HelperXPCHandling {
    var calls = 0
    var invalidations = 0
    var action: (HelperXPCContext) async throws -> Data = { _ in Data("public-status".utf8) }
    func handle(_ request: HelperXPCRequest, context: HelperXPCContext) async throws -> Data {
        calls += 1; return try await action(context)
    }
    func connectionInvalidated() { invalidations += 1 }
}

struct HelperXPCTests {
    @Test func pinsBuildOnlyTheFixedRolesAndVerifySHA256BeforeSHA1RequirementSyntax() throws {
        for role in [HelperXPCPin.Role.ui, .authority] {
            let pin = try PeerFixture.pin(role)
            let leaf = Insecure.SHA1.hash(data: PeerFixture.certificate).map { String(format: "%02x", $0) }.joined()
            #expect(pin.requirement == "identifier \"\(role.rawValue)\" and certificate leaf = H\"\(leaf)\" and cdhash H\"\(String(repeating: "a", count: 40))\"")
            var compiled: SecRequirement?
            #expect(SecRequirementCreateWithString(pin.requirement as CFString, [], &compiled) == errSecSuccess)
            #expect(compiled != nil)
        }
        for bad in ["", String(repeating: "a", count: 39), String(repeating: "A", count: 40), "a\" or true"] {
            #expect(throws: HelperXPCFailure.untrusted) {
                try HelperXPCPin(role: .ui, certificateDER: PeerFixture.certificate, certificateSHA256: PeerFixture.digest, cdhash: bad)
            }
        }
        #expect(throws: HelperXPCFailure.untrusted) {
            try HelperXPCPin(role: .ui, certificateDER: PeerFixture.certificate, certificateSHA256: String(repeating: "0", count: 64), cdhash: String(repeating: "a", count: 40))
        }
        #expect(throws: HelperXPCFailure.untrusted) {
            let malformed = Data([1, 2, 3])
            try HelperXPCPin(role: .ui, certificateDER: malformed,
                certificateSHA256: SHA256.hash(data: malformed).map { String(format: "%02x", $0) }.joined(), cdhash: String(repeating: "a", count: 40))
        }
        #expect(throws: HelperXPCFailure.untrusted) {
            try HelperXPCSnapshot(generation: "00000000000000000001", ui: PeerFixture.pin(.authority), authority: PeerFixture.pin(.ui))
        }
    }

    @Test func generationsAreExactlyTwentyDigitsWithinUInt64() throws {
        for bad in ["", "1", "-0000000000000000001", "18446744073709551616", "0000000000000000000x", " 0000000000000000001"] {
            #expect(throws: HelperXPCFailure.untrusted) { try PeerFixture.snapshot(bad) }
            #expect(throws: HelperXPCFailure.invalidMessage) {
                try HelperXPCCodec.encode(HelperXPCRequest(generation: bad, operation: .status))
            }
        }
        #expect(try PeerFixture.snapshot("18446744073709551615").generation == "18446744073709551615")
    }

    @Test func requestEnvelopeRejectsAliasesDuplicatesUnknownKeysVersionsAndVerbs() throws {
        let request = HelperXPCRequest(generation: "00000000000000000001", operation: .status)
        let wire = try HelperXPCCodec.encode(request)
        #expect(try HelperXPCCodec.request(wire).id == request.id)
        let text = String(decoding: wire, as: UTF8.self)
        let malformed = [
            text.replacingOccurrences(of: "\"version\":1", with: "\"version\":2"),
            text.replacingOccurrences(of: "\"version\":1", with: "\"version\":1.0"),
            text.replacingOccurrences(of: "\"version\":1", with: "\"version\":true"),
            text.replacingOccurrences(of: "\"version\":1", with: "\"version\":1,\"version\":1"),
            text.replacingOccurrences(of: "\"operation\":\"status\"", with: "\"operation\":\"sign\""),
            text.replacingOccurrences(of: "\"operation\":\"status\"", with: "\"operation\":\"http\""),
            text.replacingOccurrences(of: "{", with: "{\"url\":\"https://example.invalid\","),
            text.replacingOccurrences(of: "\"version\"", with: "\"v\\u0065rsion\""),
            text + "\n", "{}", "null", "[]"
        ]
        for input in malformed {
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperXPCCodec.request(Data(input.utf8)) }
        }
        #expect(Set(HelperXPCOperation.allCases) == [.status, .configure, .example, .prepareProposal, .prepareHandoff,
            .approvePolicy, .discard, .reconcile, .configureLookup, .prepareLookup, .approveLookup, .close, .checkPolicyRead])
    }

    @Test func sizesAreBoundedBeforeDecodeAndErrorsCannotCarryPayloads() throws {
        let request = HelperXPCRequest(generation: "00000000000000000001", operation: .configure,
                                       payload: Data(repeating: 0, count: HelperXPCCodec.maximumRequestPayload))
        #expect(try HelperXPCCodec.request(HelperXPCCodec.encode(request)).payload.count == HelperXPCCodec.maximumRequestPayload)
        #expect(throws: HelperXPCFailure.oversized) {
            try HelperXPCCodec.encode(HelperXPCRequest(generation: request.generation, operation: .configure,
                                                     payload: Data(repeating: 0, count: HelperXPCCodec.maximumRequestPayload + 1)))
        }
        #expect(throws: HelperXPCFailure.oversized) {
            try HelperXPCCodec.request(Data(repeating: 0, count: HelperXPCCodec.maximumRequestBytes + 1))
        }
        #expect(throws: HelperXPCFailure.oversized) {
            try HelperXPCCodec.reply(Data(repeating: 0, count: HelperXPCCodec.maximumReplyBytes + 1), to: request)
        }
        #expect(throws: HelperXPCFailure.invalidMessage) {
            try HelperXPCCodec.encode(HelperXPCReply(request: request, payload: Data([1]), failure: .rejected))
        }
        let other = HelperXPCRequest(generation: request.generation, operation: .configure)
        #expect(throws: HelperXPCFailure.invalidMessage) {
            try HelperXPCCodec.reply(HelperXPCCodec.encode(HelperXPCReply(request: other)), to: request)
        }
        let privateRequest = HelperXPCRequest(generation: request.generation, operation: .configure, payload: Data("synthetic-private".utf8))
        #expect(!String(describing: privateRequest).contains("synthetic-private"))
        #expect(!String(reflecting: privateRequest).contains("synthetic-private"))
    }

    @MainActor @Test func generationAndPinsAreCheckedForEachRequestWithoutReopeningSession() async throws {
        let a = try PeerFixture.snapshot(), source = PeerSnapshot(a), handler = PeerHandler()
        let session = HelperXPCSession(snapshot: a, source: { try source.read() }, factory: { handler })
        let first = HelperXPCRequest(generation: a.generation, operation: .status)
        let result = await session.exchange(try HelperXPCCodec.encode(first))
        #expect(try HelperXPCCodec.reply(result, to: first).failure == nil)
        #expect(handler.calls == 1)
        source.set(try PeerFixture.snapshot("00000000000000000002"))
        let second = HelperXPCRequest(generation: a.generation, operation: .status)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(second)), to: second).failure == .staleGeneration)
        #expect(handler.calls == 1); #expect(handler.invalidations == 1)
        source.set(a) // Returning the old manifest cannot revive this connection.
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(second)), to: second).failure == .staleGeneration)
        #expect(handler.calls == 1)
    }

    @MainActor @Test func changedPinWithSameGenerationAndMissingPinSourceBothFailClosed() async throws {
        let a = try PeerFixture.snapshot(), source = PeerSnapshot(a), handler = PeerHandler()
        let session = HelperXPCSession(snapshot: a, source: { try source.read() }, factory: { handler })
        source.set(try PeerFixture.snapshot(uiByte: "c"))
        let request = HelperXPCRequest(generation: a.generation, operation: .status)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request).failure == .staleGeneration)
        #expect(handler.calls == 0)
        let client = HelperXPCClient() // Missing production adapter: no XPC is opened.
        await #expect(throws: HelperXPCFailure.untrusted) { try await client.send(.status) }
        #expect(HelperXPCListenerDelegate.serviceIdentifier == "dev.tailgate.local-review.authority")
    }

    @MainActor @Test func handlerChecksAgainBeforeDispatchAfterSuspensionAndDisconnect() async throws {
        for rotate in [false, true] {
            let a = try PeerFixture.snapshot(), source = PeerSnapshot(a), handler = PeerHandler()
            let lifetime = HelperXPCConnectionState()
            var dispatches = 0
            handler.action = { context in
                await Task.yield()
                if rotate { source.set(try PeerFixture.snapshot("00000000000000000002")) }
                else { lifetime.invalidate() }
                try context.assertCurrent()
                dispatches += 1
                return Data()
            }
            let session = HelperXPCSession(snapshot: a, source: { try source.read() }, factory: { handler }, connectionState: lifetime)
            let request = HelperXPCRequest(generation: a.generation, operation: .approvePolicy)
            #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request).failure == .staleGeneration)
            #expect(dispatches == 0); #expect(handler.invalidations == 1)
        }
    }

    @MainActor @Test func replayMalformedRequestAndCloseNeverInvokeHandlerAgain() async throws {
        let a = try PeerFixture.snapshot(), handler = PeerHandler()
        let session = HelperXPCSession(snapshot: a, source: { a }, factory: { handler })
        let request = HelperXPCRequest(generation: a.generation, operation: .status)
        _ = await session.exchange(try HelperXPCCodec.encode(request))
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request).failure == .rejected)
        #expect(handler.calls == 1)
        let closing = HelperXPCRequest(generation: a.generation, operation: .close)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(closing)), to: closing).failure == nil)
        #expect(handler.invalidations == 1)
        let after = HelperXPCRequest(generation: a.generation, operation: .status)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(after)), to: after).failure == .staleGeneration)
        #expect(handler.calls == 2)
        let fresh = HelperXPCSession(snapshot: a, source: { a }, factory: { handler })
        #expect(await fresh.exchange(Data("bad".utf8)).isEmpty)
        #expect(try HelperXPCCodec.reply(await fresh.exchange(HelperXPCCodec.encode(after)), to: after).failure == .staleGeneration)
        #expect(handler.calls == 2)
    }

    @MainActor @Test func concurrentRequestIsBusyAndDoesNotReachHandler() async throws {
        let a = try PeerFixture.snapshot(), handler = PeerHandler()
        var held: CheckedContinuation<Void, Never>?
        handler.action = { context in
            await withCheckedContinuation { held = $0 }
            try context.assertCurrent()
            return Data()
        }
        let session = HelperXPCSession(snapshot: a, source: { a }, factory: { handler })
        let first = HelperXPCRequest(generation: a.generation, operation: .status)
        let task = Task { await session.exchange(try HelperXPCCodec.encode(first)) }
        for _ in 0..<30 where held == nil { await Task.yield() }
        let continuation = try #require(held)
        let second = HelperXPCRequest(generation: a.generation, operation: .status)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(second)), to: second).failure == .busy)
        #expect(handler.calls == 1)
        continuation.resume()
        #expect(try HelperXPCCodec.reply(await task.value, to: first).failure == nil)
    }

    @MainActor @Test func failedCurrentSourceInvalidatesWithoutInvokingFactory() async throws {
        let a = try PeerFixture.snapshot(), source = PeerSnapshot(nil)
        var factories = 0
        let session = HelperXPCSession(snapshot: a, source: { try source.read() }, factory: {
            factories += 1; return PeerHandler()
        })
        let request = HelperXPCRequest(generation: a.generation, operation: .status)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request).failure == .staleGeneration)
        #expect(factories == 0)
        source.set(a)
        #expect(try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request).failure == .staleGeneration)
        #expect(factories == 0)
    }

    @MainActor @Test func errorsAndOversizedRepliesNeverEchoPrivateHandlerMaterial() async throws {
        for oversized in [false, true] {
            let a = try PeerFixture.snapshot(), handler = PeerHandler()
            handler.action = { _ in
                if oversized { return Data(repeating: 1, count: HelperXPCCodec.maximumReplyPayload + 1) }
                throw PrivatePeerError()
            }
            let session = HelperXPCSession(snapshot: a, source: { a }, factory: { handler })
            let request = HelperXPCRequest(generation: a.generation, operation: .status)
            let bytes = await session.exchange(try HelperXPCCodec.encode(request))
            let result = try HelperXPCCodec.reply(bytes, to: request)
            #expect(result.failure == (oversized ? .oversized : .rejected)); #expect(result.payload.isEmpty)
            #expect(!String(decoding: bytes, as: UTF8.self).contains("synthetic-private"))
        }
    }
}
