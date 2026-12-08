import Foundation
import Testing
import TailgateCore
@testable import TailgateLive

private enum PreviewTestError: Error { case privateMarker }
private actor PreviewWire: HTTPTransport {
    private var replies: [Result<HTTPResult, Error>]
    private(set) var requests: [URLRequest] = []
    private(set) var unguardedCalls = 0
    private let beforeDispatchHook: (@MainActor @Sendable (Int) -> Void)?
    init(_ replies: [Result<HTTPResult, Error>], beforeDispatchHook: (@MainActor @Sendable (Int) -> Void)? = nil) {
        self.replies = replies; self.beforeDispatchHook = beforeDispatchHook
    }
    func send(_ request: URLRequest, limit: Int) async throws -> HTTPResult {
        unguardedCalls += 1
        return try record(request)
    }
    @MainActor func sendWrite(_ request: URLRequest, limit: Int,
                              beforeDispatch: @escaping @MainActor () throws -> Void) async throws -> HTTPResult {
        if let beforeDispatchHook { beforeDispatchHook(await requests.count) }
        try beforeDispatch()
        return try await record(request)
    }
    private func record(_ request: URLRequest) throws -> HTTPResult {
        requests.append(request)
        guard !replies.isEmpty else { throw PreviewTestError.privateMarker }
        return try replies.removeFirst().get()
    }
}
private func previewReply(_ body: String = "", status: Int = 200,
                          headers: [String: String] = [:]) -> Result<HTTPResult, Error> {
    .success(.init(status: status, headers: headers, body: Data(body.utf8)))
}
private let previewToken = previewReply(#"{"access_token":"dummy-preview-token","token_type":"Bearer","expires_in":3600}"#)
private let previewHeaders = ["etag": "\"preview-v1\"", "content-type": "application/hujson"]
private let previewBase = #"{"acls":[],"grants":[],"ssh":[],"tagOwners":{"tag:unused-client":["autogroup:admin"]},"tests":[]}"#
private let previewDestination = "tag:workload-pilot-fresh"
private func previewConfig(source: String = "tag:unused-client", label: String = "tailgate-pilot-v86",
                           tailnet: String = "example.invalid") -> LiveTagPreviewConfiguration {
    .init(tailnet: tailnet, proposalLabel: label, sourceTag: source,
          reader: OAuthCredential(clientID: "dummy-reader-client", secret: "dummy-reader-secret"))
}
private func previewScript(validation: Result<HTTPResult, Error> = previewReply(),
                           finalPolicy: Result<HTTPResult, Error> = previewReply(previewBase, headers: previewHeaders),
                           finalInventory: Result<HTTPResult, Error> = previewReply(#"{"devices":[]}"#)) -> [Result<HTTPResult, Error>] {
    [previewToken, previewReply(previewBase, headers: previewHeaders),
     previewToken, previewReply(#"{"devices":[]}"#),
     previewToken, validation,
     previewToken, finalPolicy,
     previewToken, finalInventory]
}
@MainActor private final class PreviewSessionState {
    var valid = true
    var instant = ContinuousClock.now
}

@MainActor struct LiveTagPreviewTests {
    private func planner(_ wire: PreviewWire, config: LiveTagPreviewConfiguration = previewConfig()) -> LiveTagPreview {
        LiveTagPreview(loadConfiguration: { config }, transport: wire, destination: { previewDestination })
    }
    private func assertOnlyReadOperations(_ wire: PreviewWire) async throws {
        let requests = await wire.requests
        #expect(await wire.unguardedCalls == 0)
        #expect(!requests.contains { $0.httpMethod == "POST" && $0.url?.path.hasSuffix("/acl") == true })
        for request in requests {
            #expect(request.url?.host == "api.tailscale.com")
            #expect(request.url?.scheme == "https")
            if request.url?.path == "/api/v2/oauth/token" {
                let body = String(decoding: try #require(request.httpBody), as: UTF8.self)
                let scope = try #require(body.components(separatedBy: "&scope=").last?.removingPercentEncoding)
                #expect(scope == "devices:core:read" || scope == "policy_file:read devices:core:read devices:posture_attributes:read")
                #expect(body.contains("client_id=dummy-reader-client"))
                #expect(!scope.split(separator: " ").contains("policy_file"))
            } else {
                #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer dummy-preview-token")
            }
        }
    }

    @Test func exactLiveSequenceUsesOnlyReaderAndReturnsFullCandidateAndDiff() async throws {
        let wire = PreviewWire(previewScript()), subject = planner(wire)
        let review = try await subject.prepare()
        #expect(review.sourceTag == "tag:unused-client")
        #expect(review.proposalLabel == "tailgate-pilot-v86")
        #expect(review.destinationTag == previewDestination)
        #expect(review.etag == "\"preview-v1\"")
        #expect(review.serverValidation == .validated)
        #expect(subject.currentReview?.id == review.id)
        let requests = await wire.requests
        let sequence = requests.map { request -> String in
            let url = request.url!
            let query = url.query.map { "?" + $0 } ?? ""
            return request.httpMethod! + " " + url.path + query
        }
        #expect(sequence == [
            "POST /api/v2/oauth/token", "GET /api/v2/tailnet/example.invalid/acl",
            "POST /api/v2/oauth/token", "GET /api/v2/tailnet/example.invalid/devices?fields=all",
            "POST /api/v2/oauth/token", "POST /api/v2/tailnet/example.invalid/acl/validate",
            "POST /api/v2/oauth/token", "GET /api/v2/tailnet/example.invalid/acl",
            "POST /api/v2/oauth/token", "GET /api/v2/tailnet/example.invalid/devices?fields=all"
        ])
        #expect(requests[5].httpBody == review.candidate)
        #expect(requests[5].value(forHTTPHeaderField: "Content-Type") == "application/hujson")
        #expect(review.diff == (try Compiler.reviewDiff(base: Data(previewBase.utf8), candidate: review.candidate)))
        #expect(review.diff.hasPrefix("--- current policy (normalized)\n+++ proposed policy (normalized)"))
        #expect(review.diff.contains("+")); #expect(review.diff.contains("443"))
        let document = try #require(JSONSerialization.jsonObject(with: review.candidate) as? [String: Any])
        let grants = try #require(document["grants"] as? [[String: Any]])
        #expect(grants.count == 1)
        #expect(grants[0]["src"] as? [String] == ["tag:unused-client"])
        #expect(grants[0]["dst"] as? [String] == [previewDestination])
        #expect(grants[0]["ip"] as? [String] == ["tcp:443"])
        let tests = try #require(document["tests"] as? [[String: Any]])
        #expect(tests[0]["accept"] as? [String] == [previewDestination + ":443"])
        #expect(tests[0]["deny"] as? [String] == [previewDestination + ":22", previewDestination + ":80"])
        #expect(review.candidate.count <= 65_536); #expect(review.diff.utf8.count <= 131_072)
        try await assertOnlyReadOperations(wire)
        subject.discard(); #expect(subject.currentReview == nil)
    }

    @Test func invalidTrustedSelectorsAndTailnetFailBeforeAnyHTTP() async throws {
        for config in [previewConfig(source: "*"), previewConfig(label: "bad label"), previewConfig(tailnet: "https://evil.invalid")] {
            let wire = PreviewWire([]), subject = planner(wire, config: config)
            await #expect(throws: LiveTagPreviewFailure.configuration) { try await subject.prepare() }
            #expect(await wire.requests.isEmpty); #expect(subject.currentReview == nil)
        }
        let wire = PreviewWire([]), subject = LiveTagPreview(loadConfiguration: { throw PreviewTestError.privateMarker }, transport: wire)
        await #expect(throws: LiveTagPreviewFailure.configuration) { try await subject.prepare() }
        #expect(await wire.requests.isEmpty)
    }

    @Test func freshDestinationsGeneratedWithoutCallerProposals() async throws {
        let wire = PreviewWire(previewScript() + previewScript())
        let subject = LiveTagPreview(loadConfiguration: { previewConfig() }, transport: wire)
        let first = try await subject.prepare(), second = try await subject.prepare()
        #expect(first.destinationTag.hasPrefix("tag:workload-pilot-"))
        #expect(first.destinationTag != second.destinationTag)
        #expect(first.id != second.id); #expect(subject.currentReview?.id == second.id)
        try await assertOnlyReadOperations(wire)
    }

    @Test func unsupportedAndMissingSourcePoliciesStopBeforeRemoteValidation() async throws {
        for (base, expected) in [
            (previewBase.replacingOccurrences(of: "tag:unused-client", with: "tag:another-client"), LiveTagPreviewFailure.unsupportedPolicy),
            (previewBase.replacingOccurrences(of: "\"acls\":[]", with: "\"acls\":[{}]"), .unsupportedPolicy),
            ("{ // unsupported comments\n" + String(previewBase.dropFirst()), .invalidDocument),
            (previewBase.replacingOccurrences(of: "\"ssh\":[]", with: "\"ssh\":[],\"hosts\":{}"), .unsupportedPolicy),
            (previewBase.replacingOccurrences(of: "\"tests\":[]", with: "\"tests\":[],\"tests\":[]"), .invalidDocument)
        ] {
            let wire = PreviewWire([previewToken, previewReply(base, headers: previewHeaders), previewToken, previewReply(#"{"devices":[]}"#)])
            let subject = planner(wire)
            await #expect(throws: expected) { try await subject.prepare() }
            #expect(await wire.requests.count == 4); #expect(subject.currentReview == nil)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func weakETagAndPartialPolicyFailClosedBeforeInventory() async throws {
        let invalid = LiveReadFailure(resource: .policy, phase: .response, cause: .invalidResponse)
        for (response, expected) in [
            (previewReply(previewBase, headers: ["etag": "W/\"v1\"", "content-type": "application/hujson"]), invalid),
            (previewReply(previewBase, headers: ["content-type": "application/hujson"]), invalid),
            (previewReply(previewBase, status: 206, headers: previewHeaders), .init(resource: .policy, phase: .get, cause: .http(.partialContent))),
            (previewReply("", headers: previewHeaders), invalid)
        ] {
            let wire = PreviewWire([previewToken, response]), subject = planner(wire)
            await #expect(throws: expected) { try await subject.prepare() }
            #expect(await wire.requests.count == 2); #expect(subject.currentReview == nil)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func paginatedOrMalformedInventoryStopsBeforeValidation() async throws {
        let invalid = LiveReadFailure(resource: .inventory, phase: .response, cause: .invalidResponse)
        for (response, expected) in [
            (previewReply(#"{"devices":[]}"#, headers: ["link": "<https://example.invalid/next>; rel=next"]), invalid),
            (previewReply(#"{"devices":[]}"#, headers: ["x-pagination-total": "5"]), invalid),
            (previewReply(#"{"devices":[]}"#, status: 206), .init(resource: .inventory, phase: .get, cause: .http(.partialContent))),
            (previewReply(#"{"devices":[],"next":"opaque"}"#), invalid),
            (previewReply(#"{"devices":[{"id":"broken"}]}"#), invalid)
        ] {
            let wire = PreviewWire([previewToken, previewReply(previewBase, headers: previewHeaders), previewToken, response])
            let subject = planner(wire)
            await #expect(throws: expected) { try await subject.prepare() }
            #expect(await wire.requests.count == 4); #expect(subject.currentReview == nil)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func occupiedDestinationStopsBeforeValidation() async throws {
        let inventory = #"{"devices":[{"id":"one","nodeId":"node-one","nodeKey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","authorized":true,"tags":["tag:workload-pilot-fresh"],"name":"device.example.invalid","hostname":"device"}]}"#
        let wire = PreviewWire([previewToken, previewReply(previewBase, headers: previewHeaders), previewToken, previewReply(inventory)])
        let subject = planner(wire)
        await #expect(throws: LiveTagPreviewFailure.occupiedTag) { try await subject.prepare() }
        #expect(await wire.requests.count == 4); #expect(subject.currentReview == nil)
        try await assertOnlyReadOperations(wire)
    }

    @Test func failedValidationReturnsExplicitlyUnvalidatedReadOnlyPreviewWithoutRetry() async throws {
        for (response, expected) in [(previewReply("private-marker", status: 403), LiveTagPreviewValidationFailure.rejected),
                                     (previewReply(#"{"message":"private-marker"}"#), .rejected),
                                     (.failure(PreviewTestError.privateMarker), .unavailable)] {
            let wire = PreviewWire(previewScript(validation: response)), subject = planner(wire)
            let review = try await subject.prepare()
            #expect(review.serverValidation == .notValidated(expected))
            #expect(!review.diff.contains("private-marker"))
            #expect(!String(decoding: review.candidate, as: UTF8.self).contains("private-marker"))
            #expect(await wire.requests.count == 10)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func changedPolicyVersionOrBytesReturnsNoReviewAndNeverRetries() async throws {
        for response in [previewReply(previewBase, headers: ["etag": "\"preview-v2\"", "content-type": "application/hujson"]),
                         previewReply(previewBase + " ", headers: previewHeaders)] {
            let wire = PreviewWire(previewScript(finalPolicy: response)), subject = planner(wire)
            await #expect(throws: LiveTagPreviewFailure.stale) { try await subject.prepare() }
            #expect(subject.currentReview == nil); #expect(await wire.requests.count == 8)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func changedOrIncompleteFinalInventoryNeverReturnsCandidate() async throws {
        let changed = #"{"devices":[{"id":"one","nodeId":"node-one","nodeKey":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","authorized":true,"tags":[],"name":"device.example.invalid","hostname":"device"}]}"#
        for (response, isStale) in [(previewReply(changed), true),
                                   (previewReply(#"{"devices":[]}"#, headers: ["x-next-page": "2"]), false)] {
            let wire = PreviewWire(previewScript(finalInventory: response)), subject = planner(wire)
            if isStale {
                await #expect(throws: LiveTagPreviewFailure.stale) { try await subject.prepare() }
            } else {
                await #expect(throws: LiveReadFailure(resource: .inventory, phase: .response, cause: .invalidResponse)) {
                    try await subject.prepare()
                }
            }
            #expect(subject.currentReview == nil); #expect(await wire.requests.count == 10)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func finalDispatchFenceCanStopEachReadOrValidationRequest() async throws {
        for stopBefore in 0..<10 {
            let state = PreviewSessionState()
            let wire = PreviewWire(previewScript(), beforeDispatchHook: { index in
                if index == stopBefore { state.valid = false }
            })
            let subject = LiveTagPreview(loadConfiguration: { previewConfig() }, validateSession: {
                if !state.valid { throw PreviewTestError.privateMarker }
            }, transport: wire)
            await #expect(throws: LiveTagPreviewFailure.obsolete) { try await subject.prepare() }
            #expect(await wire.requests.count == stopBefore); #expect(subject.currentReview == nil)
            try await assertOnlyReadOperations(wire)
        }
    }

    @Test func expiryAndDiscardRevokeLocallyOwnedReview() async throws {
        let state = PreviewSessionState(), wire = PreviewWire(previewScript())
        let subject = LiveTagPreview(loadConfiguration: { previewConfig() }, transport: wire, clock: { state.instant })
        _ = try await subject.prepare()
        #expect(subject.currentReview != nil)
        state.instant = state.instant.advanced(by: .seconds(121))
        #expect(subject.currentReview == nil)
        let expiredWire = PreviewWire(previewScript(), beforeDispatchHook: { index in
            if index == 9 { state.instant = state.instant.advanced(by: .seconds(121)) }
        })
        let expired = LiveTagPreview(loadConfiguration: { previewConfig() }, transport: expiredWire, clock: { state.instant })
        await #expect(throws: LiveTagPreviewFailure.obsolete) { try await expired.prepare() }
        #expect(expired.currentReview == nil)
    }

    @Test func diagnosticMessagesAreFixedAndNeverEchoUnderlyingErrors() async throws {
        let wire = PreviewWire([.failure(PreviewTestError.privateMarker)]), subject = planner(wire)
        do { _ = try await subject.prepare(); Issue.record("Expected bounded read failure") }
        catch {
            #expect(error as? LiveReadFailure == .init(resource: .policy, phase: .oauth, cause: .unavailable))
            #expect(!error.localizedDescription.contains("privateMarker"))
            #expect(!error.localizedDescription.contains("dummy-reader"))
            #expect(!error.localizedDescription.contains("example.invalid"))
        }
        #expect(await wire.requests.count == 1); #expect(subject.currentReview == nil)
    }

    @Test func readerDiagnosticsPreserveResourcePhaseAndAllowlistedHTTPStatus() async throws {
        for inventory in [false, true] {
            for oauth in [false, true] {
                var script: [Result<HTTPResult, Error>] = inventory
                    ? [previewToken, previewReply(previewBase, headers: previewHeaders)] : []
                if !oauth { script.append(previewToken) }
                script.append(previewReply("private-response-marker", status: 403))
                let wire = PreviewWire(script), subject = planner(wire)
                let expected = LiveReadFailure(resource: inventory ? .inventory : .policy,
                                               phase: oauth ? .oauth : .get, cause: .http(.forbidden))
                do { _ = try await subject.prepare(); Issue.record("Expected a classified reader failure") }
                catch {
                    #expect(error as? LiveReadFailure == expected)
                    #expect(error.localizedDescription.contains("HTTP 403"))
                    #expect(!error.localizedDescription.contains("private-response-marker"))
                }
                #expect(subject.currentReview == nil)
                #expect(await wire.requests.count == script.count)
                try await assertOnlyReadOperations(wire)
            }
        }
    }

    @Test func policyDefinedDestinationIsAnInvalidProposalNotUnsupportedPolicy() async throws {
        let base = previewBase.replacingOccurrences(of: "\"tag:unused-client\":[\"autogroup:admin\"]",
            with: "\"tag:unused-client\":[\"autogroup:admin\"],\"" + previewDestination + "\":[\"autogroup:admin\"]")
        let wire = PreviewWire([previewToken, previewReply(base, headers: previewHeaders), previewToken, previewReply(#"{"devices":[]}"#)])
        let subject = planner(wire)
        await #expect(throws: LiveTagPreviewFailure.invalidProposal) { try await subject.prepare() }
        #expect(await wire.requests.count == 4); #expect(subject.currentReview == nil)
    }

    @Test func preservesExistingSupportedPolicyInsteadOfSubstitutingFixture() async throws {
        let base = #"{"acls":[],"grants":[{"src":["tag:unused-client"],"dst":["tag:existing"],"ip":["tcp:8443"]}],"ssh":[],"tagOwners":{"tag:unused-client":["autogroup:admin"],"tag:existing":["autogroup:admin"]},"tests":[{"src":"tag:unused-client","proto":"tcp","accept":["tag:existing:8443"],"deny":["tag:existing:22"]}]}"#
        let script = [previewToken, previewReply(base, headers: previewHeaders), previewToken, previewReply(#"{"devices":[]}"#),
                      previewToken, previewReply(), previewToken, previewReply(base, headers: previewHeaders), previewToken, previewReply(#"{"devices":[]}"#)]
        let wire = PreviewWire(script), subject = planner(wire)
        let review = try await subject.prepare()
        let old = try #require(JSONSerialization.jsonObject(with: Data(base.utf8)) as? [String: Any])
        let candidate = try #require(JSONSerialization.jsonObject(with: review.candidate) as? [String: Any])
        let oldGrants = try #require(old["grants"] as? [NSDictionary])
        let newGrants = try #require(candidate["grants"] as? [NSDictionary])
        let oldTests = try #require(old["tests"] as? [NSDictionary])
        let newTests = try #require(candidate["tests"] as? [NSDictionary])
        #expect(newGrants.count == 2); #expect(newGrants[0] == oldGrants[0])
        #expect(newTests.count == 2); #expect(newTests[0] == oldTests[0])
        #expect(review.diff.contains("tag:existing")); #expect(review.diff.contains("tcp:8443"))
        #expect(review.diff == (try Compiler.reviewDiff(base: Data(base.utf8), candidate: review.candidate)))
        try await assertOnlyReadOperations(wire)
    }

    @Test func malformedGeneratedProposalNeverStartsNetwork() async throws {
        let wire = PreviewWire([])
        let subject = LiveTagPreview(loadConfiguration: { previewConfig() }, transport: wire, destination: { "tag:existing" })
        await #expect(throws: LiveTagPreviewFailure.configuration) { try await subject.prepare() }
        #expect(await wire.requests.isEmpty)
    }

    @Test func previewTransportRejectsPolicyWriteWriterScopeAndForeignEndpoints() async throws {
        let wire = PreviewWire([])
        let transport = LiveTagPreviewTransport(tailnet: "example.invalid", underlying: wire, validate: {})
        for (url, method, body) in [
            ("https://api.tailscale.com/api/v2/tailnet/example.invalid/acl", "POST", "{}"),
            ("https://api.tailscale.com/api/v2/oauth/token", "POST", "grant_type=client_credentials&scope=policy_file"),
            ("https://api.tailscale.com/api/v2/oauth/token", "POST", "grant_type=client_credentials&client_id=x&client_secret=y&scope=policy_file&scope=devices%3Acore%3Aread"),
            ("https://evil.invalid/api/v2/tailnet/example.invalid/acl", "GET", ""),
            ("https://api.tailscale.com/api/v2/tailnet/other.invalid/acl", "GET", ""),
            ("https://api.tailscale.com/api/v2/tailnet/example.invalid/devices?fields=all&next=2", "GET", "")
        ] {
            var request = URLRequest(url: URL(string: url)!)
            request.httpMethod = method; if !body.isEmpty { request.httpBody = Data(body.utf8) }
            await #expect(throws: TailnetAPIError.invalidInput) { try await transport.send(request, limit: 4096) }
            await #expect(throws: TailnetAPIError.notDispatched) { try await transport.sendWrite(request, limit: 4096, beforeDispatch: {}) }
        }
        #expect(await wire.requests.isEmpty)
    }
}
