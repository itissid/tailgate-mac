import CryptoKit
import Foundation
import Security
import Testing
@testable import TailgateLive

// No real app, peer, manifest, Keychain or network. Exercise bootstrap admission
// and the same fixed blocked handler returned by the production listener factory.
private enum RuntimeFixture {
    // Public disposable test certificate; no private key is present or used.
    static let certificate = Data(base64Encoded: "MIIDIzCCAgugAwIBAgIUYwcYZOORS1M7DJm10HL6iqqVKhQwDQYJKoZIhvcNAQELBQAwJzElMCMGA1UEAwwcVGFpbGdhdGUgU3ludGhldGljIFBlZXIgVGVzdDAeFw0yNjEyMDcxODI1NTNaFw0yNjEyMDgxODI1NTNaMCcxJTAjBgNVBAMMHFRhaWxnYXRlIFN5bnRoZXRpYyBQZWVyIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC2FohgpkAVDH7r0Yp1zIiexRuaHYCufjQphZZFpR3nyuoVQOHfJQQzY1wVXkwf1hT6Ax7ebBMZwTy2HO4RUEEVj0AYy7bYG1bBlX7ZQ5W7vQnWitC7mFN4WuQSBvs1d7zXlp812KcZ+ZcA6iTSv41phAkWCKUvqU/hJi6vp4TlRLjFYwl1DZURn6jcW8i+J672J4ayxwVWst/WP1uBQIXs6dbLBblSAJnErmQ/lntulH9BtirMnunm+5uoGXlIW3YXbWhIbyZSM8e59kvdNm84N8p9wJjoslgBDfoDnzPtDPvJTqvcTzjcq8bxOwk1pGD8Y1geg8zhcSBhNtapIZO5AgMBAAGjRzBFMB0GA1UdDgQWBBQatWyYtW26hx9bP5+YE9o24c5MSTAMBgNVHRMBAf8EAjAAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMDMA0GCSqGSIb3DQEBCwUAA4IBAQA+rDmpeBSB9I7iO14gaO0/XBMkY0ImKk34qeWAqVb61BesqzDLzgJ0fMzOdo+t1BZOnqbHlsTRndCPSl85GT8EPeEEHza0yLhtuv3lcsQX65bwEnO+EgZOAI6u8sag2mhbuU4cwLrOCqO2JIuK390n8AqFfZtU0bVlDJT4py6krWYF42kwcLVWfDEHWAEUlxi7MDvBhHCBsTd8ejXoPqlzJEN50+M+NnScLQIn0ZshjtWoiyujy8yNS4QMil5iiE5H/FU1j0veRcEe9N3ewQSaEsBKb43BVPw6vY4Gk8Jp+qFG3tOZkQ6N8hT4TDg3e2Sf+dCqaL/HXTzGqnuonPq3")!
    static func snapshot(_ generation: String = "00000000000000000001") throws -> HelperXPCSnapshot {
        let digest = SHA256.hash(data: certificate).map { String(format: "%02x", $0) }.joined()
        let ui = try HelperXPCPin(role: .ui, certificateDER: certificate, certificateSHA256: digest,
                                  cdhash: String(repeating: "a", count: 40))
        let helper = try HelperXPCPin(role: .authority, certificateDER: certificate, certificateSHA256: digest,
                                      cdhash: String(repeating: "b", count: 40))
        return try HelperXPCSnapshot(generation: generation, ui: ui, authority: helper)
    }
}
private final class RuntimeSource: @unchecked Sendable {
    private let lock = NSLock()
    private var value: HelperXPCSnapshot?
    init(_ value: HelperXPCSnapshot?) { self.value = value }
    func set(_ value: HelperXPCSnapshot?) { lock.lock(); defer { lock.unlock() }; self.value = value }
    func read() throws -> HelperXPCSnapshot {
        lock.lock(); defer { lock.unlock() }
        guard let value else { throw HelperXPCFailure.untrusted }
        return value
    }
}
@MainActor struct HelperAuthorityRuntimeTests {
    private enum Failure: Error { case privateDetail }

    @Test func localProcessesCannotResolveGenericAuthorityOrFallback() throws {
        for bundle in ["dev.tailgate.local-review", "dev.tailgate.local-review.authority"] {
            var resolutions = 0
            #expect(throws: MacTrustError.untrustedApplication) {
                try AuthoritySelector.open(bundleIdentifier: bundle, developerID: {
                    resolutions += 1
                    throw Failure.privateDetail
                })
            }
            #expect(resolutions == 0)
        }
        var productionResolutions = 0
        #expect(throws: Failure.privateDetail) {
            try AuthoritySelector.open(bundleIdentifier: "dev.tailgate.mac", developerID: {
                productionResolutions += 1
                throw Failure.privateDetail
            })
        }
        #expect(productionResolutions == 1)
    }

    @Test func untrustedRuntimeNeverCallsResolver() throws {
        var resolutions = 0
        #expect(throws: HelperXPCFailure.untrusted) {
            try HelperAuthorityRuntime.resolve(source: { throw Failure.privateDetail }, handler: { _ in
                resolutions += 1
                throw Failure.privateDetail
            })
        }
        #expect(resolutions == 0)
    }

    @Test func helperScopeHasOneFixedDistinctServiceAndNoLegacyFallback() {
        let marker = NSObject()
        let query = PilotStoreRules.query(slot: "configuration", keychain: marker, scope: .helper)
        #expect(query[kSecAttrService as String] as? String == "dev.tailgate.local-review.authority.v1")
        #expect(query[kSecAttrService as String] as? String != PilotStoreRules.service)
        #expect((query[kSecMatchSearchList as String] as? [NSObject]) == [marker])
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == false)
        #expect(query[kSecUseAuthenticationUI as String] as? String == kSecUseAuthenticationUIFail as String)
        #expect(query[kSecReturnData as String] == nil)
        #expect(query[kSecValueData as String] == nil)
    }

    @Test func readinessModeCanNeverAddressSavedConfiguration() throws {
        try PilotStoreRules.validateReadinessSlot("self-check-" + UUID().uuidString.lowercased())
        for slot in ["configuration", "lookup-reader", "pilot-enrolled-v1", "receipt", "self-check-*"] {
            #expect(throws: MacTrustError.invalidInput) { try PilotStoreRules.validateReadinessSlot(slot) }
        }
    }

    @Test func blockedProductionHandlerCannotReportNotConfiguredOrEnableSetup() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        var resolutions = 0
        let session = HelperXPCSession(snapshot: snapshot, source: { snapshot }, factory: {
            resolutions += 1
            return try HelperAuthorityRuntime.blockedHandler(source: { snapshot })
        })
        let status = HelperXPCRequest(generation: snapshot.generation, operation: .status)
        let reply = try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(status)), to: status)
        #expect(reply.failure == nil)
        guard case .status(let state) = try HelperOperationPayloadCodec.decodeOutput(reply.payload, for: .status) else {
            Issue.record("Missing bounded setup status"); return
        }
        #expect(state == .legacyBlocked)
        #expect(resolutions == 1)
        let setup = HelperSetupPayload(tailnet: "fixture.invalid", proposalLabel: "fixture",
            sourceTag: "tag:fixture", readClientID: "reader-fixture", readSecret: "reader-only",
            writeClientID: "writer-fixture", writeSecret: "writer-only")
        let configure = HelperXPCRequest(generation: snapshot.generation, operation: .configure,
            payload: try HelperOperationPayloadCodec.encodeInput(.configure(setup), for: .configure))
        let failure = try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(configure)), to: configure)
        #expect(failure.failure == .rejected)
        #expect(failure.payload.isEmpty)
        #expect(resolutions == 1)
        for op in [HelperXPCOperation.example, .reconcile] {
            let request = HelperXPCRequest(generation: snapshot.generation, operation: op)
            let result = try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request)
            #expect(result.failure == .rejected)
            #expect(result.payload.isEmpty)
        }
    }

    @Test func staleOrMalformedRequestNeverResolvesBackend() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let source = RuntimeSource(snapshot)
        var resolutions = 0
        let session = HelperXPCSession(snapshot: snapshot, source: { try source.read() }, factory: {
            resolutions += 1
            return try HelperAuthorityRuntime.blockedHandler(source: { try source.read() })
        })
        source.set(nil)
        let request = HelperXPCRequest(generation: snapshot.generation, operation: .status)
        let reply = try HelperXPCCodec.reply(await session.exchange(HelperXPCCodec.encode(request)), to: request)
        #expect(reply.failure == .staleGeneration)
        #expect(resolutions == 0)
        source.set(snapshot) // A previously invalidated session stays invalid.
        _ = await session.exchange(try HelperXPCCodec.encode(request))
        #expect(resolutions == 0)
        let malformed = HelperXPCSession(snapshot: snapshot, source: { snapshot }, factory: {
            resolutions += 1
            return try HelperAuthorityRuntime.blockedHandler(source: { snapshot })
        })
        #expect(await malformed.exchange(Data("not-a-request".utf8)).isEmpty)
        #expect(resolutions == 0)
    }

    @Test func blockedHandlerRevalidatesIdentityAndCannotReviveAfterClose() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let source = RuntimeSource(snapshot)
        let handler = try HelperAuthorityRuntime.blockedHandler(source: { try source.read() })
        let context = HelperXPCContext(sessionID: UUID(), generation: snapshot.generation, validate: {})
        let request = HelperXPCRequest(generation: snapshot.generation, operation: .status)
        source.set(try RuntimeFixture.snapshot("00000000000000000002"))
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await handler.handle(request, context: context) }
        source.set(snapshot)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await handler.handle(request, context: context) }
        let fresh = try HelperAuthorityRuntime.blockedHandler(source: { snapshot })
        let close = HelperXPCRequest(generation: snapshot.generation, operation: .close)
        #expect(try await fresh.handle(close, context: context).isEmpty)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await fresh.handle(request, context: context) }
    }

    @Test func invalidHelperIdentityRejectsStoreConstructionBeforeKeychainOpen() {
        #expect(throws: Failure.privateDetail) {
            _ = try PilotItems(helperSource: { throw Failure.privateDetail })
        }
    }
}
