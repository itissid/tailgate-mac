import Foundation
import Security
import Testing
@testable import TailgateLive

// Dummy data and in-memory stores/transports only. No Keychain or live calls.
@MainActor private final class ReaderItems: HelperReaderSetupStorage, PilotStoreDiagnosticProviding {
    var values: [String: Data] = [:]
    var reads: [String] = []
    var adds: [String] = []
    var deny = false
    var interruptAdd = false
    var addFailure: (PilotStoreDiagnostic.Stage, OSStatus)?
    var postAddFailure: (PilotStoreDiagnostic.Stage, OSStatus)?
    var raceDuplicate = false
    var missingStage: PilotStoreDiagnostic.Stage = .itemFind
    var afterRead: (() -> Void)?
    var afterAdd: (() -> Void)?
    var savedSetupStoreDiagnostic = PilotStoreDiagnostic()
    func get(_ slot: String) throws -> Data {
        reads.append(slot)
        defer { afterRead?() }
        if deny {
            savedSetupStoreDiagnostic.begin(.itemRead)
            try savedSetupStoreDiagnostic.check(errSecAuthFailed)
        }
        guard let value = values[slot] else {
            savedSetupStoreDiagnostic.begin(missingStage)
            try savedSetupStoreDiagnostic.check(errSecItemNotFound)
            throw MacTrustError.missing
        }
        return value
    }
    func add(_ slot: String, _ value: Data) throws {
        adds.append(slot)
        if let (stage, status) = addFailure {
            savedSetupStoreDiagnostic.begin(stage)
            try savedSetupStoreDiagnostic.check(status)
        }
        if raceDuplicate { values[slot] = Data("concurrent-created-record".utf8) }
        guard values[slot] == nil else { throw MacTrustError.replay }
        values[slot] = value
        afterAdd?()
        if let (stage, status) = postAddFailure {
            savedSetupStoreDiagnostic.begin(stage)
            try savedSetupStoreDiagnostic.check(status)
        }
        if interruptAdd { throw MacTrustError.unavailable }
    }
}
private actor ReaderWire: HTTPTransport {
    var requests: [URLRequest] = []
    let responses: [HTTPResult]
    let afterResponse: @MainActor @Sendable (Int) -> Void
    init(_ responses: [HTTPResult] = [
        .init(status: 200, headers: [:], body: Data("{\"access_token\":\"fixture-token\",\"token_type\":\"Bearer\",\"expires_in\":300}".utf8)),
        .init(status: 200, headers: ["etag": "\"fixture-etag\"", "content-type": "application/hujson"], body: Data("{\"grants\":[]}".utf8))
    ], afterResponse: @escaping @MainActor @Sendable (Int) -> Void = { _ in }) {
        self.responses = responses; self.afterResponse = afterResponse
    }
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        requests.append(request)
        let index = requests.count - 1
        guard index < responses.count else { throw TailnetAPIError.unavailable }
        await afterResponse(index + 1)
        return responses[index]
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int, beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        try beforeDispatch()
        return try await send(request, limit: limit)
    }
}

@MainActor struct HelperReaderSetupTests {
    private let fields = HelperSetupPayload(tailnet: "fixture.invalid", proposalLabel: "fixture-plan", sourceTag: "tag:fixture-client",
        readClientID: "fixture-reader", readSecret: "fixture-reader-material", writeClientID: "fixture-writer", writeSecret: "fixture-writer-material")
    private func context(_ snapshot: HelperXPCSnapshot, id: UUID = UUID(), validate: @escaping () throws -> Void = {}) -> HelperXPCContext {
        .init(sessionID: id, generation: snapshot.generation, validate: validate)
    }
    private func handler(_ items: ReaderItems, _ snapshot: HelperXPCSnapshot,
                         source: HelperXPCSnapshotSource? = nil, wire: ReaderWire = ReaderWire()) -> HelperReaderAuthorityHandler {
        HelperReaderAuthorityHandler(snapshot: snapshot, source: source ?? { snapshot }, setup: HelperReaderSetup(items: items)) { tailnet, credential, validate in
            let api = try TailnetAPI(tailnet: tailnet, transport: HelperReaderTransport(underlying: wire, validate: validate))
            _ = try await api.getPolicy(using: credential)
        }
    }
    private func call(_ handler: HelperReaderAuthorityHandler, _ context: HelperXPCContext, _ operation: HelperXPCOperation,
                      _ input: HelperOperationInput = .none) async throws -> HelperOperationOutput {
        let payload = try HelperOperationPayloadCodec.encodeInput(input, for: operation)
        let request = HelperXPCRequest(generation: context.generation, operation: operation, payload: payload)
        return try HelperOperationPayloadCodec.decodeOutput(await handler.handle(request, context: context), for: operation)
    }
    private func seed(_ items: ReaderItems) throws {
        #expect(try HelperReaderSetup(items: items).save(fields, validate: {}) == .saved)
    }

    @Test func freshSaveIsOneImmutableRecordNoNetworkAndSurvivesNewSession() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems(), wire = ReaderWire()
        let h = handler(items, snapshot, wire: wire), c = context(snapshot)
        guard case .status(.notConfigured) = try await call(h, c, .status) else { Issue.record("Expected missing setup"); return }
        guard case .setup(.saved) = try await call(h, c, .configure, .configure(fields)) else { Issue.record("Expected saved setup"); return }
        #expect(items.adds == [HelperReaderSetup.slot])
        #expect(items.values.count == 1)
        #expect(await wire.requests.isEmpty)
        guard case .setup(.failed(let duplicate)) = try await call(h, c, .configure, .configure(fields)) else { Issue.record("Expected duplicate"); return }
        #expect(duplicate.reason == .alreadyConfigured)
        #expect(items.adds.count == 1)
        h.connectionInvalidated()
        let reopened = handler(items, snapshot, wire: wire), reopenedContext = context(snapshot)
        guard case .status(.configured) = try await call(reopened, reopenedContext, .status) else { Issue.record("Expected saved setup after restart"); return }
        #expect(await wire.requests.isEmpty)
        guard case .policyRead(.policyReadable) = try await call(reopened, reopenedContext, .checkPolicyRead) else { Issue.record("Expected reader success"); return }
        let requests = await wire.requests
        #expect(requests.count == 2)
        #expect(requests.map(\.httpMethod) == ["POST", "GET"])
        #expect(requests.map { $0.url!.path } == ["/api/v2/oauth/token", "/api/v2/tailnet/fixture.invalid/acl"])
        let oauth = String(decoding: requests[0].httpBody!, as: UTF8.self)
        #expect(oauth.contains("client_id=fixture-reader&client_secret=fixture-reader-material"))
        #expect(oauth.contains("scope=policy_file%3Aread%20devices%3Acore%3Aread%20devices%3Aposture_attributes%3Aread"))
        #expect(!oauth.contains(fields.writeClientID))
        #expect(!oauth.contains(fields.writeSecret))
        #expect(requests[1].httpBody == nil)
        #expect(Set(items.reads) == [HelperReaderSetup.slot])
    }

    @Test func missingDeniedAndPartialAreDistinctAndNeverOverwrite() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        for kind in 0...2 {
            let items = ReaderItems(), wire = ReaderWire()
            if kind == 1 { items.deny = true }
            if kind == 2 { items.values[HelperReaderSetup.slot] = Data("{interrupted".utf8) }
            let h = handler(items, snapshot, wire: wire), c = context(snapshot)
            let status = try await call(h, c, .status)
            if kind == 0 {
                guard case .status(.notConfigured) = status else { Issue.record("Expected missing"); return }
                guard case .policyRead(.failed(let failure)) = try await call(h, c, .checkPolicyRead) else { Issue.record("Expected missing reader setup"); return }
                #expect(failure.reason == .notConfigured)
            } else {
                guard case .statusFailure(let failure) = status else { Issue.record("Expected bounded failure"); return }
                #expect(failure.reason == (kind == 1 ? .accessDenied : .partialConfiguration))
                if kind == 1 { #expect(failure.storeDiagnostic?.text == "item-read:-25293") }
                guard case .setup(.failed(let saveFailure)) = try await call(h, c, .configure, .configure(fields)) else { Issue.record("Expected denied save"); return }
                #expect(saveFailure.reason == failure.reason)
                #expect(items.adds.isEmpty)
            }
            #expect(await wire.requests.isEmpty)
        }
    }

    @Test func confirmedItemAddDenialIsNotReportedAsPossiblySaved() throws {
        for status in [errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired, errSecUserCanceled] {
            let items = ReaderItems(); items.addFailure = (.itemAdd, status)
            let outcome = try HelperReaderSetup(items: items).save(fields, validate: {})
            guard case .failed(let failure) = outcome else { Issue.record("Expected confirmed add denial"); return }
            #expect(failure.step == .storeCreate && failure.reason == .accessDenied)
            #expect(failure.storeDiagnostic?.text == "item-add:\(status)")
            #expect(!failure.localizedDescription.contains("may already exist"))
            #expect(!failure.localizedDescription.contains("save was not confirmed"))
            #expect(items.values.isEmpty && items.reads == [HelperReaderSetup.slot] && items.adds == [HelperReaderSetup.slot])
        }
    }

    @Test func postAddVerificationDenialAndUnclassifiedAddFailureRemainUnconfirmed() throws {
        for stage in [PilotStoreDiagnostic.Stage.itemFind, .persistedACL, .filesystemAfter] {
            let items = ReaderItems(); items.postAddFailure = (stage, errSecAuthFailed)
            guard case .failed(let failure) = try HelperReaderSetup(items: items).save(fields, validate: {}) else { Issue.record("Expected post-add uncertainty"); return }
            #expect(failure.step == .storeCreate && failure.reason == .saveUnconfirmed)
            #expect(failure.storeDiagnostic?.text == stage.rawValue + ":\(errSecAuthFailed)")
            #expect(items.values.count == 1 && items.reads.count == 1 && items.adds.count == 1)
        }
        let items = ReaderItems(); items.addFailure = (.itemAdd, errSecNotAvailable)
        guard case .failed(let failure) = try HelperReaderSetup(items: items).save(fields, validate: {}) else { Issue.record("Expected unknown add result"); return }
        #expect(failure.reason == .saveUnconfirmed)
        #expect(items.reads.count == 1 && items.adds.count == 1)
    }

    @Test func interruptedAddNeverRepairsOrDeletesAndNextStatusClassifiesRecord() async throws {
        let items = ReaderItems()
        items.interruptAdd = true
        let setup = HelperReaderSetup(items: items)
        guard case .failed(let failure) = try setup.save(fields, validate: {}) else { Issue.record("Expected unconfirmed save"); return }
        #expect(failure.step == .storeCreate && failure.reason == .saveUnconfirmed)
        #expect(items.values.count == 1)
        guard case .status(.configured) = setup.status() else { Issue.record("Durable complete record should be recognized"); return }
        #expect(try setup.save(fields, validate: {}) == .failed(.init(step: .storeCreate, reason: .alreadyConfigured)))
        #expect(items.adds.count == 1)
        items.values[HelperReaderSetup.slot] = Data()
        guard case .statusFailure(let partial) = setup.status() else { Issue.record("Expected partial"); return }
        #expect(partial.reason == .partialConfiguration)
        _ = try setup.save(fields, validate: {})
        #expect(items.adds.count == 1)
    }

    @Test func onlyFindAbsenceAdmitsSaveAndAtomicDuplicateNeverOverwrites() throws {
        for stage in [PilotStoreDiagnostic.Stage.keychainOpen, .itemRead, .filesystemAfter] {
            let items = ReaderItems(); items.missingStage = stage
            let setup = HelperReaderSetup(items: items)
            guard case .statusFailure(let failure) = setup.status() else { Issue.record("Missing at a non-find stage is not absent setup"); return }
            #expect(failure.reason == .storeUnavailable)
            guard case .failed(let saveFailure) = try setup.save(fields, validate: {}) else { Issue.record("Must not create after ambiguous missing"); return }
            #expect(saveFailure.reason == .storeUnavailable)
            #expect(items.adds.isEmpty)
        }
        let items = ReaderItems(); items.raceDuplicate = true
        let setup = HelperReaderSetup(items: items)
        #expect(try setup.save(fields, validate: {}) == .failed(.init(step: .storeCreate, reason: .alreadyConfigured)))
        #expect(items.values[HelperReaderSetup.slot] == Data("concurrent-created-record".utf8))
        #expect(items.adds.count == 1)
    }

    @Test func legacyUnknownWriteCannotBlockFreshReadSetupOrEnableAnyWriteVerb() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems(), wire = ReaderWire()
        for slot in ["configuration", "pilot-intent-active-v1", "pilot-journal-head-v1", "pilot-enrolled-v1", "receipt"] {
            items.values[slot] = Data("legacy-unknown-do-not-touch".utf8)
        }
        let before = items.values
        let h = handler(items, snapshot, wire: wire), c = context(snapshot)
        for operation in HelperXPCOperation.allCases where ![.status, .configure, .checkPolicyRead, .discard, .close].contains(operation) {
            let request = HelperXPCRequest(generation: snapshot.generation, operation: operation)
            await #expect(throws: HelperXPCFailure.rejected) { try await h.handle(request, context: c) }
        }
        #expect(items.reads.isEmpty && items.adds.isEmpty)
        #expect(await wire.requests.isEmpty)
        guard case .setup(.saved) = try await call(h, c, .configure, .configure(fields)) else { Issue.record("Fresh read-only setup must not require legacy handoff"); return }
        for (slot, value) in before { #expect(items.values[slot] == value) }
        #expect(Set(items.reads) == [HelperReaderSetup.slot])
    }

    @Test func invalidSetupHasExactBoundedReasonAndNoStorageOrNetwork() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems(), wire = ReaderWire()
        let h = handler(items, snapshot, wire: wire), c = context(snapshot)
        let good = try HelperOperationPayloadCodec.encodeInput(.configure(fields), for: .configure)
        for (key, value, reason): (String, String, HelperReaderFailure.Reason) in [
            ("tailnet", "https://private.invalid", .invalidTailnet), ("proposalLabel", "bad value", .invalidProposalLabel),
            ("sourceTag", "*", .invalidSourceTag), ("readClientID", "", .readIDLength),
            ("readSecret", "bad secret", .readSecretCharacters), ("writeClientID", fields.readClientID, .sameIDs),
            ("writeSecret", fields.readSecret, .sameSecrets)
        ] {
            var object = try #require(JSONSerialization.jsonObject(with: good) as? [String: Any])
            object[key] = value
            let bytes = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
            let request = HelperXPCRequest(generation: snapshot.generation, operation: .configure, payload: bytes)
            let result = try await h.handle(request, context: c)
            guard case .setup(.failed(let failure)) = try HelperOperationPayloadCodec.decodeOutput(result, for: .configure) else { Issue.record("Expected validation diagnostic"); return }
            #expect(failure.step == .validation && failure.reason == reason)
            #expect(!String(decoding: result, as: UTF8.self).contains("private.invalid"))
        }
        #expect(items.reads.isEmpty && items.adds.isEmpty)
        #expect(await wire.requests.isEmpty)
    }

    @Test func wrongSessionGenerationAndDisconnectNeverReachStorage() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems()
        let source = RuntimeSource(snapshot)
        let h = handler(items, snapshot, source: { try source.read() }), c = context(snapshot)
        _ = try await call(h, c, .discard)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, context(snapshot), .status) }
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, c, .status) }
        let fresh = handler(items, snapshot, source: { try source.read() })
        source.set(try RuntimeFixture.snapshot("00000000000000000002"))
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(fresh, c, .status) }
        source.set(snapshot)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(fresh, c, .status) }
        let closed = handler(items, snapshot)
        _ = try await call(closed, c, .close)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(closed, c, .status) }
        #expect(items.reads.isEmpty && items.adds.isEmpty)
    }

    @Test func changedPinnedClientAndRevocationBeforeCreateNeverTouchSetup() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let wrongUI = try HelperXPCPin(role: .ui, certificateDER: RuntimeFixture.certificate,
            certificateSHA256: snapshot.ui.certificateSHA256, cdhash: String(repeating: "c", count: 40))
        let source = RuntimeSource(try HelperXPCSnapshot(generation: snapshot.generation, ui: wrongUI, authority: snapshot.authority))
        let items = ReaderItems()
        let h = handler(items, snapshot, source: { try source.read() }), c = context(snapshot)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, c, .configure, .configure(fields)) }
        #expect(items.reads.isEmpty && items.adds.isEmpty)
        source.set(snapshot)
        let fresh = handler(items, snapshot, source: { try source.read() })
        items.afterRead = { source.set(nil) }
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(fresh, c, .configure, .configure(fields)) }
        #expect(items.adds.isEmpty && items.values.isEmpty)
    }

    @Test func revocationImmediatelyAfterDurableSaveDoesNotUndoOrRevive() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems()
        let source = RuntimeSource(snapshot)
        let h = handler(items, snapshot, source: { try source.read() }), c = context(snapshot)
        items.afterAdd = { source.set(nil) }
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, c, .configure, .configure(fields)) }
        #expect(items.adds.count == 1 && items.values.count == 1)
        source.set(snapshot)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, c, .status) }
        #expect(try HelperReaderSetup(items: items).load() == fields)
    }

    @Test func revocationDuringOAuthPreventsPolicyGETAndSuccessReply() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let source = RuntimeSource(snapshot)
        let items = ReaderItems(); try seed(items)
        let wire = ReaderWire(afterResponse: { count in if count == 1 { source.set(nil) } })
        let h = handler(items, snapshot, source: { try source.read() }, wire: wire)
        await #expect(throws: HelperXPCFailure.staleGeneration) { try await call(h, context(snapshot), .checkPolicyRead) }
        #expect(await wire.requests.count == 1)
    }

    @Test func failuresReportOnlyBoundedReaderPhaseAndHTTPStatus() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let token = HTTPResult(status: 200, headers: [:], body: Data("{\"access_token\":\"fixture-token\",\"token_type\":\"Bearer\",\"expires_in\":300}".utf8))
        let privateResponse = Data("private-server-detail https://private.invalid fixture-reader-material".utf8)
        for (responses, step, reason, status): ([HTTPResult], HelperReaderFailure.Step, HelperReaderFailure.Reason, HelperReaderFailure.HTTPStatus?) in [
            ([.init(status: 401, headers: [:], body: privateResponse)], .readerOAuth, .httpRejected, .unauthorized),
            ([token, .init(status: 403, headers: [:], body: privateResponse)], .policyGET, .httpRejected, .forbidden),
            ([token, .init(status: 200, headers: [:], body: privateResponse)], .policyResponse, .invalidResponse, nil),
            ([.init(status: 599, headers: [:], body: privateResponse)], .readerOAuth, .httpRejected, nil)
        ] {
            let items = ReaderItems(); try seed(items)
            let h = handler(items, snapshot, wire: ReaderWire(responses)), c = context(snapshot)
            guard case .policyRead(.failed(let failure)) = try await call(h, c, .checkPolicyRead) else { Issue.record("Expected typed reader failure"); return }
            #expect(failure.step == step && failure.reason == reason && failure.httpStatus == status)
            let encoded = try HelperOperationPayloadCodec.encodeOutput(.policyRead(.failed(failure)), for: .checkPolicyRead)
            for text in [String(decoding: encoded, as: UTF8.self), failure.localizedDescription, String(reflecting: failure)] {
                for forbidden in [fields.readSecret, fields.writeSecret, "private.invalid", "private-server-detail", "599"] { #expect(!text.contains(forbidden)) }
            }
        }
    }

    @Test func arbitraryReadErrorsAreNeverSerializedOrDisplayed() async throws {
        let snapshot = try RuntimeFixture.snapshot()
        let items = ReaderItems(); try seed(items)
        let h = HelperReaderAuthorityHandler(snapshot: snapshot, source: { snapshot }, setup: HelperReaderSetup(items: items)) { _, _, _ in
            throw NSError(domain: "private-server-detail https://private.invalid", code: 123456,
                          userInfo: [NSLocalizedDescriptionKey: "fixture-reader-material fixture-writer-material"])
        }
        guard case .policyRead(.failed(let failure)) = try await call(h, context(snapshot), .checkPolicyRead) else { Issue.record("Expected unclassified reader failure"); return }
        #expect(failure.step == .readerUnconfirmed && failure.reason == .unconfirmed)
        let bytes = try HelperOperationPayloadCodec.encodeOutput(.policyRead(.failed(failure)), for: .checkPolicyRead)
        for text in [String(decoding: bytes, as: UTF8.self), failure.localizedDescription] {
            for forbidden in [fields.readSecret, fields.writeSecret, "private.invalid", "private-server-detail", "123456"] { #expect(!text.contains(forbidden)) }
        }
    }

    @Test func readerTransportRejectsPolicyPostsAndArbitraryDestinations() async throws {
        let wire = ReaderWire()
        let transport = HelperReaderTransport(underlying: wire, validate: {})
        for (method, url) in [("POST", "https://api.tailscale.com/api/v2/tailnet/fixture.invalid/acl"),
                              ("GET", "https://private.invalid/api/v2/tailnet/fixture.invalid/acl"),
                              ("GET", "https://api.tailscale.com/api/v2/tailnet/fixture.invalid/devices"),
                              ("GET", "https://api.tailscale.com/api/v2/tailnet/fixture.invalid/acl?extra=1")] {
            var request = URLRequest(url: URL(string: url)!); request.httpMethod = method
            await #expect(throws: HelperXPCFailure.rejected) { try await transport.send(request, limit: 100) }
            await #expect(throws: HelperXPCFailure.rejected) { try await transport.sendWrite(request, limit: 100, beforeDispatch: {}) }
        }
        #expect(await wire.requests.isEmpty)
    }

    @Test func wireOutcomesRejectArbitraryDiagnosticAndNoncanonicalPayloads() throws {
        let failure = HelperReaderFailure(step: .storeRead, reason: .storeUnavailable)
        for (operation, output): (HelperXPCOperation, HelperOperationOutput) in [
            (.status, .statusFailure(failure)), (.configure, .setup(.saved)), (.configure, .setup(.failed(failure))),
            (.checkPolicyRead, .policyRead(.policyReadable)), (.checkPolicyRead, .policyRead(.failed(failure)))
        ] {
            let bytes = try HelperOperationPayloadCodec.encodeOutput(output, for: operation)
            _ = try HelperOperationPayloadCodec.decodeOutput(bytes, for: operation)
            #expect(throws: HelperXPCFailure.invalidMessage) { try HelperOperationPayloadCodec.decodeOutput(bytes + Data([10]), for: operation) }
        }
        for text in ["item-read:secret", "private-url:-25293", "item-read:-25293:private-value", "item-read:-123456"] {
            #expect(throws: (any Error).self) { try JSONDecoder().decode(HelperReaderStoreDiagnostic.self, from: JSONEncoder().encode(text)) }
        }
        #expect(throws: HelperXPCFailure.invalidMessage) {
            try HelperOperationPayloadCodec.decodeOutput(Data("{\"policyRead\":{\"policyReadable\":{},\"secret\":\"private-value\"}}".utf8), for: .checkPolicyRead)
        }
    }
}
