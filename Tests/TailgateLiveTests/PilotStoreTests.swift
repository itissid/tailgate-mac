import Darwin
import Foundation
import Security
import Testing
@testable import TailgateLive

/// Pure fake data only: no PilotItems construction, store opens, credential
/// reads, writes, signing identities, or interactive authentication.
struct PilotStoreTests {
    @Test func slotsAndValuesAreBounded() throws {
        for slot in ["configuration", "wrapped-key-v1", "intent_123", "a.b"] {
            try PilotStoreRules.validate(slot: slot, value: Data([1]))
        }
        for slot in ["", "../slot", "a/b", "a b", "a\n", "a\0", "é", String(repeating: "a", count: 129)] {
            #expect(throws: MacTrustError.invalidInput) { try PilotStoreRules.validate(slot: slot) }
        }
        #expect(throws: MacTrustError.invalidInput) { try PilotStoreRules.validate(slot: "slot", value: Data()) }
        #expect(throws: MacTrustError.invalidInput) {
            try PilotStoreRules.validate(slot: "slot", value: Data(repeating: 0, count: PilotStoreRules.maximumValueSize + 1))
        }
        try PilotStoreRules.validate(slot: "slot", value: Data(repeating: 0, count: PilotStoreRules.maximumValueSize))
    }

    @Test func loginPathHasNoEnvironmentOrDefaultFallback() throws {
        #expect(try PilotStoreRules.loginPath(home: "/fixture-home/account") == "/fixture-home/account/Library/Keychains/login.keychain-db")
        for home in ["", "/", "~", "relative", "/fixture-home/account/", "/fixture-home//account", "/fixture-home/../account", "/fixture-home/./account", "/fixture-home/account\0suffix"] {
            #expect(throws: MacTrustError.unavailable) { try PilotStoreRules.loginPath(home: home) }
        }
    }

    @available(macOS, deprecated: 11.0, message: "Tests the intentional legacy query shape.")
    @Test func queryUsesOnlyExplicitStoreAndStableServiceAccount() {
        let marker = NSObject()
        let query = PilotStoreRules.query(slot: "fake-slot", keychain: marker)
        let stores = query[kSecMatchSearchList as String] as? [NSObject]
        #expect(stores?.count == 1)
        #expect(stores?.first === marker)
        #expect(query[kSecAttrService as String] as? String == "dev.tailgate.local-review.pilot.v1")
        #expect(query[kSecAttrAccount as String] as? String == "fake-slot")
        #expect(query[kSecClass as String] as? String == kSecClassGenericPassword as String)
        #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == false)
        #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
        #expect(query[kSecUseAuthenticationUI as String] as? String == kSecUseAuthenticationUIFail as String)
        #expect(query[kSecAttrAccessGroup as String] == nil)
        #expect(query[kSecUseKeychain as String] == nil)
        #expect(query[kSecValueData as String] == nil)
        #expect(query[kSecReturnData as String] == nil)
    }

    @Test func statusesAreRedactedAndNeverBroadenedIntoSuccess() throws {
        try PilotStoreRules.check(errSecSuccess)
        #expect(throws: MacTrustError.missing) { try PilotStoreRules.check(errSecItemNotFound) }
        #expect(throws: MacTrustError.replay) { try PilotStoreRules.check(errSecDuplicateItem) }
        for code in [errSecAuthFailed, errSecInteractionNotAllowed, errSecInvalidKeychain, errSecParam, OSStatus(-99999)] {
            #expect(throws: MacTrustError.unavailable) { try PilotStoreRules.check(code) }
        }
    }

    @Test func diagnosticAllowlistsStatusesWithoutChangingThrownErrors() throws {
        let allowed = [errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired,
                       errSecNotAvailable, errSecInvalidKeychain, errSecNoSuchKeychain,
                       errSecParam, errSecItemNotFound, errSecDuplicateItem,
                       errSecMissingEntitlement, errSecUserCanceled]
        for stage in PilotStoreDiagnostic.Stage.allCases {
            for status in allowed + [OSStatus(-99999), OSStatus(123456)] {
                var diagnostic = PilotStoreDiagnostic()
                diagnostic.begin(stage)
                let expected: MacTrustError = status == errSecItemNotFound ? .missing :
                    (status == errSecDuplicateItem ? .replay : .unavailable)
                #expect(throws: expected) { try diagnostic.check(status) }
                let code = allowed.contains(status) ? String(status) : "other"
                #expect(diagnostic.suffix == stage.rawValue + ":" + code)
                let denied = [errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired, errSecUserCanceled].contains(status)
                #expect(diagnostic.itemAddWasDenied == (stage == .itemAdd && denied))
                #expect(diagnostic.suffix.utf8.allSatisfy {
                    (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 58
                })
            }
        }
    }

    @Test func diagnosticClearsOldStatusAtEveryStageAndDoesNotReportSuccessAsFailure() throws {
        var diagnostic = PilotStoreDiagnostic()
        diagnostic.begin(.itemAdd)
        #expect(throws: MacTrustError.unavailable) { try diagnostic.check(errSecInteractionNotAllowed) }
        diagnostic.begin(.persistedACL)
        #expect(diagnostic.suffix == "persisted-acl:unconfirmed")
        try diagnostic.check(errSecSuccess)
        #expect(diagnostic.suffix == "persisted-acl:unconfirmed")
    }

    @Test func allReadModifyDeleteAndACLGrantsMustNameOnlyExpectedApp() {
        let expected = Data([1, 2, 3])
        let tags = PilotStoreRules.authorizations
        let good = PilotStoreRules.ACLRule(authorizations: tags, applications: [expected], prompt: 0)
        #expect(PilotStoreRules.restricted([good], to: expected))
        let split = tags.map { PilotStoreRules.ACLRule(authorizations: [$0], applications: [expected], prompt: 0) }
        #expect(PilotStoreRules.restricted(split, to: expected))
        #expect(!PilotStoreRules.restricted([], to: expected))
        #expect(!PilotStoreRules.restricted([good], to: Data()))
        for apps: [Data]? in [nil, [], [Data([4])], [expected, Data([4])]] {
            #expect(!PilotStoreRules.restricted([.init(authorizations: tags, applications: apps, prompt: 0)], to: expected))
        }
        for tag in [kSecACLAuthorizationAny as String, "unknown"] {
            let broad = PilotStoreRules.ACLRule(authorizations: [tag], applications: [expected], prompt: 0)
            #expect(!PilotStoreRules.restricted([good, broad], to: expected))
        }
        for missing in tags {
            #expect(!PilotStoreRules.restricted([.init(authorizations: tags.filter { $0 != missing }, applications: [expected], prompt: 0)], to: expected))
        }
        #expect(!PilotStoreRules.restricted([.init(authorizations: tags, applications: [expected], prompt: 1)], to: expected))
    }

    @Test func persistedOwnerAndItemRulesMustBothRemainPinned() {
        let expected = Data([1, 2, 3])
        let ownerTag = kSecACLAuthorizationChangeACL as String
        let itemTags = PilotStoreRules.authorizations.filter { $0 != ownerTag }
        let item = PilotStoreRules.ACLRule(authorizations: itemTags, applications: [expected], prompt: 0)
        let owner = PilotStoreRules.ACLRule(authorizations: [ownerTag], applications: [expected], prompt: 0)
        #expect(PilotStoreRules.restricted([owner, item], to: expected))
        #expect(!PilotStoreRules.restricted([item], to: expected))
        for apps: [Data]? in [nil, [], [Data([4])]] {
            let unpinnedOwner = PilotStoreRules.ACLRule(authorizations: [ownerTag], applications: apps, prompt: 0)
            #expect(!PilotStoreRules.restricted([unpinnedOwner, item], to: expected))
        }
    }

    @Test func savedACLShapeAcceptsOnlyStandaloneRestrictionMetadataAndPinnedGrants() {
        typealias Rule = PilotStoreRules.ACLRule
        let pin = Data([1]), other = Data([2])
        let change = kSecACLAuthorizationChangeACL as String
        let owner = Rule(authorizations: [change], applications: [pin], prompt: 0)
        let rights = PilotStoreRules.authorizations.filter { $0 != change }
        let items = Rule(authorizations: rights, applications: [pin], prompt: 0)
        let integrity = Rule(authorizations: [kSecACLAuthorizationIntegrity as String], applications: nil, prompt: 0)
        let partition = Rule(authorizations: [kSecACLAuthorizationPartitionID as String], applications: nil, prompt: 0)
        let saved = [items, integrity, partition, owner]
        func accepts(_ rules: [Rule]) -> Bool {
            PilotStoreRules.restrictionFailure(rules, to: pin, persisted: true) == nil
        }
        #expect(accepts(saved))
        #expect(!PilotStoreRules.restricted(saved, to: pin)) // Never synthesize metadata during construction.
        for i in saved.indices { #expect(!accepts(saved.enumerated().filter { $0.offset != i }.map(\.element))) }
        for meta in [integrity, partition] {
            #expect(!accepts(saved + [meta]))
            let remainder = saved.filter { $0.authorizations != meta.authorizations }
            for apps: [Data]? in [[], [pin], [other]] {
                #expect(!accepts(remainder + [Rule(authorizations: meta.authorizations, applications: apps, prompt: 0)]))
            }
            #expect(!accepts(remainder + [Rule(authorizations: meta.authorizations, applications: nil, prompt: 1)]))
            for extra in [change, kSecACLAuthorizationAny as String, "unexpected"] {
                #expect(!accepts(remainder + [Rule(authorizations: meta.authorizations + [extra], applications: nil, prompt: 0)]))
            }
        }
        for apps: [Data]? in [nil, [], [other], [pin, other]] {
            #expect(!accepts([items, integrity, partition, Rule(authorizations: [change], applications: apps, prompt: 0)]))
            #expect(!accepts([owner, integrity, partition, Rule(authorizations: rights, applications: apps, prompt: 0)]))
        }
        for tag in [kSecACLAuthorizationAny as String, "unexpected"] {
            #expect(!accepts(saved + [Rule(authorizations: [tag], applications: [pin], prompt: 0)]))
        }
        #expect(!accepts(saved + [Rule(authorizations: rights, applications: [pin], prompt: 1)]))
    }

    @Test func metadataCategoriesNeverTurnPartitionUnknownOrWildcardRightsIntoGrants() {
        let integrity = kSecACLAuthorizationIntegrity as String
        let partition = kSecACLAuthorizationPartitionID as String
        let wildcard = kSecACLAuthorizationAny as String
        #expect(PilotStoreRules.classifyAuthorizations([integrity]) == .metadata(.integrityMetadata))
        #expect(PilotStoreRules.classifyAuthorizations([partition]) == .metadata(.partitionMetadata))
        #expect(PilotStoreRules.classifyAuthorizations([]) == .rejected(.authorizationsMissing))
        #expect(PilotStoreRules.classifyAuthorizations(["unknown-private-tag"]) == .rejected(.unsupportedAuthorization))
        for metadata in [integrity, partition] {
            #expect(PilotStoreRules.classifyAuthorizations([metadata, wildcard]) == .rejected(.wildcardAuthorization))
            #expect(PilotStoreRules.classifyAuthorizations([metadata, "unknown-private-tag"]) == .rejected(.unsupportedAuthorization))
            #expect(PilotStoreRules.classifyAuthorizations([metadata, metadata]) == .rejected(.mixedMetadata))
            #expect(PilotStoreRules.classifyAuthorizations([metadata] + PilotStoreRules.authorizations) == .rejected(.mixedMetadata))
        }
        #expect(PilotStoreRules.classifyAuthorizations([partition, integrity]) == .rejected(.mixedMetadata))
        #expect(PilotStoreRules.classifyAuthorizations(PilotStoreRules.authorizations) == .grants)
    }

    @Test func detailedACLPolicyIsEquivalentToTheOriginalStrictPredicate() {
        let expected = Data([1, 2, 3])
        let tags = PilotStoreRules.authorizations
        // Original predicate retained as an oracle: diagnostics must not broaden it.
        func original(_ rules: [PilotStoreRules.ACLRule], _ expected: Data) -> Bool {
            guard !expected.isEmpty, !rules.isEmpty else { return false }
            var covered = Set<String>()
            for rule in rules {
                guard !rule.authorizations.isEmpty, rule.applications == [expected], rule.prompt == 0,
                      Set(rule.authorizations).isSubset(of: Set(tags)) else { return false }
                covered.formUnion(rule.authorizations)
            }
            return covered == Set(tags)
        }
        let good = PilotStoreRules.ACLRule(authorizations: tags, applications: [expected], prompt: 0)
        let variants = [[], tags, tags + tags, [kSecACLAuthorizationAny as String],
                        [kSecACLAuthorizationIntegrity as String], [kSecACLAuthorizationPartitionID as String],
                        ["unknown-private-tag"]] + tags.map { [$0] } + tags.map { missing in tags.filter { $0 != missing } }
        for authorizations in variants {
            for apps: [Data]? in [nil, [], [Data()], [Data([4])], [expected], [expected, expected]] {
                for prompt: UInt16 in [0, 1] {
                    let rule = PilotStoreRules.ACLRule(authorizations: authorizations, applications: apps, prompt: prompt)
                    for rules in [[rule], [good, rule], [rule, good]] {
                        for pin in [Data(), expected] {
                            #expect(PilotStoreRules.restricted(rules, to: pin) == original(rules, pin))
                        }
                    }
                }
            }
        }
        #expect(PilotStoreRules.restrictionFailure([.init(authorizations: tags, applications: [Data([4])], prompt: 0)], to: expected) == .applicationMismatch)
        #expect(PilotStoreRules.restrictionFailure([.init(authorizations: tags, applications: [expected], prompt: 1)], to: expected) == .prompt)
        #expect(PilotStoreRules.restrictionFailure([], to: expected) == .missingRights)
    }

    @Test func aclDiagnosticsContainOnlyFixedCategoriesAndResetBeforeTheNextOperation() {
        for reason in PilotStoreDiagnostic.ACLFailure.allCases {
            var diagnostic = PilotStoreDiagnostic()
            diagnostic.begin(.persistedACL)
            diagnostic.note(reason)
            #expect(diagnostic.suffix == "persisted-acl:unconfirmed:" + reason.rawValue)
            #expect(diagnostic.suffix.utf8.allSatisfy { (97...122).contains($0) || $0 == 45 || $0 == 58 })
            diagnostic.begin(.itemRead)
            #expect(diagnostic.suffix == "item-read:unconfirmed")
        }
    }

    @Test func scratchInspectionRequiresAnExactCanonicalReadinessAccount() throws {
        let id = "01234567-89ab-4cde-8fab-0123456789ab"
        try PilotStoreRules.validateScratch(slot: "self-check-" + id)
        for slot in ["", "self-check-", "self-check-*", "self-check-" + id.uppercased(),
                     "configuration", "lookup-reader", "self-check-" + id + "/suffix", "self-check-" + id + "\n"] {
            #expect(throws: MacTrustError.invalidInput) { try PilotStoreRules.validateScratch(slot: slot) }
        }
    }

    @Test func singleChildParentAllowanceNeverIgnoresDirectoryIdentityOrOwnership() {
        var before = stat()
        before.st_dev = 1; before.st_ino = 2; before.st_uid = 501; before.st_gid = 20
        before.st_mode = S_IFDIR | 0o700; before.st_nlink = 3
        #expect(PilotStoreRules.sameProtectedParent(before, before, allowSingleChild: false))
        #expect(PilotStoreRules.sameProtectedParent(before, before, allowSingleChild: true))
        var child = before; child.st_nlink = 4
        #expect(PilotStoreRules.sameProtectedParent(before, child, allowSingleChild: true))
        #expect(!PilotStoreRules.sameProtectedParent(before, child, allowSingleChild: false))
        for links: nlink_t in [0, 1, 2, 5, 10] {
            var bad = before; bad.st_nlink = links
            #expect(!PilotStoreRules.sameProtectedParent(before, bad, allowSingleChild: true))
        }
        var changed: [stat] = []
        var bad = child; bad.st_dev = 2; changed.append(bad)
        bad = child; bad.st_ino = 3; changed.append(bad)
        bad = child; bad.st_uid = 502; changed.append(bad)
        bad = child; bad.st_gid = 21; changed.append(bad)
        bad = child; bad.st_mode = S_IFDIR | 0o755; changed.append(bad)
        bad = child; bad.st_mode = S_IFDIR | 0o777; changed.append(bad)
        bad = child; bad.st_mode = S_IFLNK | 0o700; changed.append(bad)
        bad = child; bad.st_mode = S_IFREG | 0o700; changed.append(bad)
        for after in changed { #expect(!PilotStoreRules.sameProtectedParent(before, after, allowSingleChild: true)) }
        var file = before; file.st_mode = S_IFREG | 0o600
        #expect(!PilotStoreRules.sameProtectedParent(file, file, allowSingleChild: true))
    }

    @Test func loginDBMayBeReadableButNeverExternallyWritableOrLinked() {
        let uid: uid_t = 501
        var info = stat()
        info.st_uid = uid
        info.st_mode = S_IFREG | 0o644
        info.st_nlink = 1
        info.st_size = 100
        #expect(PilotStoreRules.safeMetadata(info, directory: false, uid: uid))
        for mode in [S_IFREG | 0o664, S_IFREG | 0o646, S_IFLNK | 0o644, S_IFDIR | 0o755, S_IFIFO | 0o600] {
            var bad = info; bad.st_mode = mode
            #expect(!PilotStoreRules.safeMetadata(bad, directory: false, uid: uid))
        }
        var bad = info; bad.st_uid = 502
        #expect(!PilotStoreRules.safeMetadata(bad, directory: false, uid: uid))
        bad = info; bad.st_uid = 0
        #expect(!PilotStoreRules.safeMetadata(bad, directory: false, uid: uid))
        bad = info; bad.st_nlink = 2
        #expect(!PilotStoreRules.safeMetadata(bad, directory: false, uid: uid))
        bad = info; bad.st_size = 0
        #expect(!PilotStoreRules.safeMetadata(bad, directory: false, uid: uid))
        var directory = stat(); directory.st_uid = 0; directory.st_mode = S_IFDIR | 0o755
        #expect(PilotStoreRules.safeMetadata(directory, directory: true, uid: uid))
        directory.st_mode = S_IFDIR | 0o777
        #expect(!PilotStoreRules.safeMetadata(directory, directory: true, uid: uid))
    }
}
