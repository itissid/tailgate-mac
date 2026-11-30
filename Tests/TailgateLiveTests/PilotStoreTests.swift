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
