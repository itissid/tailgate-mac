import Darwin
import Foundation
import Security

/// Intentionally uses only the existing login *file* Keychain, never the signing
/// Keychain, a default/search-list store, or the Data Protection Keychain.
/// Callers must restrict writes to explicit user provisioning/authority actions.
/// A locked store fails without UI; the user can unlock it in macOS and retry.
@available(macOS, deprecated: 10.10, message: "Intentional legacy file-Keychain pilot; no permissive fallback.")
@MainActor final class PilotItems {
    private let path: String
    private let appPath: String
    private let scope: PilotStoreRules.Scope
    private let helperSource: HelperXPCSnapshotSource?
    private let helperSnapshot: HelperXPCSnapshot?
    private(set) var diagnostic = PilotStoreDiagnostic()

    /// Retained for the installed-binary scratch readiness check only. This mode
    /// cannot address saved configuration, authority records or write history.
    init() throws {
        try LocalInstall.validate()
        scope = .readiness
        helperSource = nil
        helperSnapshot = nil
        appPath = Bundle.main.bundleURL.path
        path = try PilotStoreRules.loginPath(home: Self.accountHome())
        // No Keychain open, unlock, cache, item access or provisioning here.
    }

    /// Helper-only storage, never selected by a client or a fallback. The default
    /// source verifies the real fixed helper bundle/path and running signature.
    /// Missing manifest or cutover failure rejects before any Keychain operation.
    convenience init(helperSource: @escaping HelperXPCSnapshotSource = HelperInstallSnapshot.source(for: .authority)) throws {
        try self.init(scope: .helper, verifiedSource: helperSource)
    }

    /// Separate reviewed successor. Never scans or retries an older service name.
    convenience init(previewHelperSource: @escaping HelperXPCSnapshotSource) throws {
        try self.init(scope: .reviewedHelper, verifiedSource: previewHelperSource)
    }

    private init(scope: PilotStoreRules.Scope, verifiedSource: @escaping HelperXPCSnapshotSource) throws {
        helperSnapshot = try verifiedSource()
        helperSource = verifiedSource
        self.scope = scope
        appPath = Bundle.main.bundleURL.path
        path = try PilotStoreRules.loginPath(home: Self.accountHome())
    }

    private func validateInstalledIdentity() throws {
        if scope != .readiness {
            guard let helperSource, let helperSnapshot,
                  try helperSource() == helperSnapshot else { throw MacTrustError.untrustedApplication }
        } else {
            try LocalInstall.validate()
        }
    }

    private func validateScope(_ slot: String) throws {
        if scope == .readiness { try PilotStoreRules.validateReadinessSlot(slot) }
    }

    func add(_ slot: String, _ value: Data) throws {
        diagnostic.begin(.input)
        try PilotStoreRules.validate(slot: slot, value: value)
        try validateScope(slot)
        try withKeychain(afterItemAdd: true) { keychain in
            diagnostic.begin(.aclBuild)
            let access = try restrictedAccess()
            var query = PilotStoreRules.query(slot: slot, keychain: keychain, scope: scope)
            query.removeValue(forKey: kSecMatchSearchList as String)
            query[kSecUseKeychain as String] = keychain
            query[kSecAttrAccess as String] = access
            query[kSecValueData as String] = value
            try validateInstalledIdentity()
            diagnostic.begin(.itemAdd)
            try check(SecItemAdd(query as CFDictionary, nil))
            _ = try find(slot, in: keychain) // Verify the persisted ACL without reading the secret.
            // No upsert, ACL repair, or rollback deletion on a failed add.
        }
    }

    func get(_ slot: String) throws -> Data {
        diagnostic.begin(.input)
        try PilotStoreRules.validate(slot: slot)
        try validateScope(slot)
        return try withKeychain { keychain in
            let item = try find(slot, in: keychain)
            var length: UInt32 = 0
            var bytes: UnsafeMutableRawPointer?
            try validateInstalledIdentity()
            diagnostic.begin(.itemRead)
            try check(SecKeychainItemCopyAttributesAndData(item, nil, nil, nil, &length, &bytes))
            defer { SecKeychainItemFreeAttributesAndData(nil, bytes) }
            guard length > 0, length <= PilotStoreRules.maximumValueSize, let bytes else { throw MacTrustError.unavailable }
            return Data(bytes: bytes, count: Int(length))
        }
    }

    func replace(_ slot: String, _ value: Data) throws {
        diagnostic.begin(.input)
        try PilotStoreRules.validate(slot: slot, value: value)
        try validateScope(slot)
        try withKeychain { keychain in
            let item = try find(slot, in: keychain)
            try validateInstalledIdentity()
            diagnostic.begin(.itemReplace)
            try value.withUnsafeBytes { bytes in
                try check(SecKeychainItemModifyAttributesAndData(item, nil, UInt32(bytes.count), bytes.baseAddress))
            }
        }
    }

    func delete(_ slot: String) throws {
        diagnostic.begin(.input)
        try PilotStoreRules.validate(slot: slot)
        try validateScope(slot)
        try withKeychain { keychain in
            let item = try find(slot, in: keychain)
            try validateInstalledIdentity()
            diagnostic.begin(.itemDelete)
            try check(SecKeychainItemDelete(item))
        }
    }

    // Admin diagnostic only: exact scratch account, metadata/ref access only.
    // Never calls get(), requests item data, repairs ACLs or mutates the store.
    func inspectScratch(_ slot: String) throws {
        diagnostic.begin(.input)
        try PilotStoreRules.validateScratch(slot: slot)
        try withKeychain { keychain in _ = try find(slot, in: keychain) }
    }

    private func find(_ slot: String, in keychain: SecKeychain) throws -> SecKeychainItem {
        diagnostic.begin(.itemFind)
        var query = PilotStoreRules.query(slot: slot, keychain: keychain, scope: scope)
        query[kSecReturnRef as String] = true
        // Refuse ambiguous matches instead of selecting an arbitrary first item.
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        try check(SecItemCopyMatching(query as CFDictionary, &result))
        guard let matches = result as? [SecKeychainItem], matches.count == 1 else { throw MacTrustError.unavailable }
        let item = matches[0]
        diagnostic.begin(.itemStore)
        var actual: SecKeychain?
        try check(SecKeychainItemCopyKeychain(item, &actual))
        guard let actual, try keychainPath(actual) == path else { throw MacTrustError.unavailable }
        diagnostic.begin(.persistedACL)
        var access: SecAccess?
        try check(SecKeychainItemCopyAccess(item, &access))
        guard let access else { throw rejectACL(.accessMissing) }
        try validateAccess(access, trusted: trustedApplication())
        return item
    }

    private func trustedApplication() throws -> SecTrustedApplication {
        // Signer/installation policy belongs to LocalInstall, not this store.
        do { try validateInstalledIdentity() } catch {
            diagnostic.note(.trustedApplicationIdentity)
            throw error
        }
        guard Bundle.main.bundleURL.path == appPath else {
            diagnostic.note(.trustedApplicationPath)
            throw MacTrustError.untrustedApplication
        }
        var trusted: SecTrustedApplication?
        try check(SecTrustedApplicationCreateFromPath(appPath, &trusted))
        guard let trusted else { throw rejectACL(.trustedApplicationMissing) }
        return trusted
    }

    private func restrictedAccess() throws -> SecAccess {
        let trusted = try trustedApplication()
        var access: SecAccess?
        try check(SecAccessCreate("Tailgate local pilot" as CFString, [trusted] as CFArray, &access))
        guard let access else { throw MacTrustError.unavailable }
        var existing: CFArray?
        try check(SecAccessCopyACLList(access, &existing))
        guard let defaults = existing as? [SecACL] else { throw MacTrustError.unavailable }
        // Pin the owner in place: removing it makes Security synthesize a
        // non-simple owner on persistence. Remove all other OS-dependent defaults,
        // including the permissive encryption rule; keep no default data grant.
        var owner: SecACL?
        for entry in defaults {
            if SecACLCopyAuthorizations(entry) as? [String] == [kSecACLAuthorizationChangeACL as String] {
                guard owner == nil else { throw MacTrustError.unavailable }
                try check(SecACLSetContents(entry, [trusted] as CFArray, "Tailgate local pilot" as CFString, []))
                owner = entry
            } else {
                try check(SecACLRemove(entry))
            }
        }
        guard let owner else { throw MacTrustError.unavailable }
        var acl: SecACL?
        try check(SecACLCreateWithSimpleContents(access, [trusted] as CFArray,
            "Tailgate local pilot" as CFString, [], &acl))
        guard let acl else { throw MacTrustError.unavailable }
        let itemRights = PilotStoreRules.authorizations.filter { $0 != kSecACLAuthorizationChangeACL as String }
        try check(SecACLUpdateAuthorizations(acl, itemRights as CFArray))
        // Removed defaults remain as tombstones in the in-memory list. Check the
        // live entries here; find() checks the entire persisted ACL after add.
        try validateACLs([owner, acl], trusted: trusted, persisted: false)
        return access
    }

    private func validateAccess(_ access: SecAccess, trusted: SecTrustedApplication) throws {
        var list: CFArray?
        try check(SecAccessCopyACLList(access, &list))
        guard let acls = list as? [SecACL] else { throw rejectACL(.listMissing) }
        guard !acls.isEmpty else { throw rejectACL(.listEmpty) }
        try validateACLs(acls, trusted: trusted, persisted: true)
    }

    private func validateACLs(_ acls: [SecACL], trusted: SecTrustedApplication, persisted: Bool) throws {
        var expected: CFData?
        try check(SecTrustedApplicationCopyData(trusted, &expected))
        guard let expected, CFDataGetLength(expected) > 0 else { throw rejectACL(.expectedApplicationData) }
        var rules: [PilotStoreRules.ACLRule] = []
        for acl in acls {
            guard let tags = SecACLCopyAuthorizations(acl) as? [String] else { throw rejectACL(.authorizationsMissing) }
            let kind = PilotStoreRules.classifyAuthorizations(tags)
            if case .rejected(let reason) = kind { throw rejectACL(reason) }
            var applications: CFArray?, unusedDescription: CFString?
            var selector = SecKeychainPromptSelector(rawValue: 0)
            try check(SecACLCopyContents(acl, &applications, &unusedDescription, &selector))
            if case .metadata(let reason) = kind {
                // Do not read or interpret the OS's checksum or partition payload.
                guard applications == nil else { throw rejectACL(reason) }
                rules.append(.init(authorizations: tags, applications: nil, prompt: selector.rawValue))
                continue
            }
            guard let apps = applications as? [SecTrustedApplication] else { throw rejectACL(.applicationsMissing) }
            guard apps.count == 1 else { throw rejectACL(.applicationCount) }
            var data: CFData?
            try check(SecTrustedApplicationCopyData(apps[0], &data))
            guard let data else { throw rejectACL(.applicationData) }
            rules.append(.init(authorizations: tags, applications: [data as Data], prompt: selector.rawValue))
        }
        if let reason = PilotStoreRules.restrictionFailure(rules, to: expected as Data, persisted: persisted) { throw rejectACL(reason) }
    }

    private func rejectACL(_ reason: PilotStoreDiagnostic.ACLFailure) -> MacTrustError {
        diagnostic.note(reason)
        return .unavailable
    }

    private func withKeychain<T>(afterItemAdd: Bool = false, _ body: (SecKeychain) throws -> T) throws -> T {
        diagnostic.begin(.identity)
        try validateInstalledIdentity()
        // The legacy APIs below do not all accept a per-call UI flag. Suppress
        // interaction for this synchronous MainActor scope and restore the prior
        // process setting. No password is collected or passed to an unlock API.
        diagnostic.begin(.interaction)
        var allowed = DarwinBoolean(false)
        try check(SecKeychainGetUserInteractionAllowed(&allowed))
        try check(SecKeychainSetUserInteractionAllowed(false))
        defer { _ = SecKeychainSetUserInteractionAllowed(allowed.boolValue) }
        diagnostic.begin(.filesystem)
        let lease = try PilotLoginFile(path: path)
        defer { lease.closeFiles() }
        diagnostic.begin(.keychainOpen)
        var keychain: SecKeychain?
        try check(SecKeychainOpen(path, &keychain))
        guard let keychain, try keychainPath(keychain) == path else { throw MacTrustError.unavailable }
        diagnostic.begin(.filesystemBefore)
        try lease.revalidate()
        let result = try body(keychain)
        diagnostic.begin(.filesystemAfter)
        try lease.revalidate(allowDatabaseReplacement: true, afterItemAdd: afterItemAdd)
        try validateInstalledIdentity()
        return result
    }

    private func check(_ status: OSStatus) throws {
        try diagnostic.check(status)
    }

    private func keychainPath(_ keychain: SecKeychain) throws -> String {
        var bytes = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        var size = UInt32(bytes.count)
        try check(SecKeychainGetPath(keychain, &size, &bytes))
        guard size > 0, size < bytes.count, bytes[Int(size)] == 0 else { throw MacTrustError.unavailable }
        return String(cString: bytes)
    }

    private static func accountHome() throws -> String {
        let uid = getuid()
        guard uid != 0, uid == geteuid(), getgid() == getegid() else { throw MacTrustError.unavailable }
        var record = passwd()
        var result: UnsafeMutablePointer<passwd>?
        var buffer = [CChar](repeating: 0, count: 65_536)
        return try buffer.withUnsafeMutableBufferPointer { bytes in
            guard getpwuid_r(uid, &record, bytes.baseAddress, bytes.count, &result) == 0,
                  result != nil, record.pw_uid == uid, let home = record.pw_dir else { throw MacTrustError.unavailable }
            return String(cString: home)
        }
    }
}

/// Only this bounded vocabulary may leave the installer diagnostic. Ordinary store
/// callers still receive the original MacTrustError; no OS error descriptions,
/// paths, item identifiers, ACL contents or secret values are retained here.
struct PilotStoreDiagnostic {
    enum Stage: String, CaseIterable {
        case input, identity, interaction, filesystem
        case keychainOpen = "keychain-open"
        case filesystemBefore = "filesystem-before"
        case filesystemAfter = "filesystem-after"
        case aclBuild = "acl-build"
        case itemAdd = "item-add"
        case itemFind = "item-find"
        case itemStore = "item-store"
        case persistedACL = "persisted-acl"
        case itemRead = "item-read"
        case itemReplace = "item-replace"
        case itemDelete = "item-delete"
    }

    // Fixed categories only, never ACL descriptions, trusted-app blobs, partition
    // lists, raw unknown tags, account identifiers or expected/observed values.
    enum ACLFailure: String, CaseIterable {
        case accessMissing = "access-missing"
        case listMissing = "acl-list-missing"
        case listEmpty = "acl-list-empty"
        case trustedApplicationIdentity = "trusted-application-identity"
        case trustedApplicationPath = "trusted-application-path"
        case trustedApplicationMissing = "trusted-application-missing"
        case expectedApplicationData = "expected-application-data"
        case authorizationsMissing = "authorizations-missing"
        case integrityMetadata = "integrity-metadata"
        case partitionMetadata = "partition-metadata"
        case mixedMetadata = "mixed-metadata-authorizations"
        case wildcardAuthorization = "wildcard-authorization"
        case unsupportedAuthorization = "unsupported-authorization"
        case applicationsMissing = "applications-missing"
        case applicationCount = "application-count"
        case applicationData = "application-data"
        case applicationMismatch = "application-mismatch"
        case prompt = "prompt-required"
        case missingRights = "required-rights-missing"
    }

    private(set) var stage: Stage = .input
    private var status: OSStatus?
    private var aclFailure: ACLFailure?

    mutating func begin(_ stage: Stage) {
        self.stage = stage
        status = nil
        aclFailure = nil
    }

    mutating func note(_ reason: ACLFailure) {
        aclFailure = reason
    }

    mutating func check(_ status: OSStatus) throws {
        if status != errSecSuccess { self.status = status }
        try PilotStoreRules.check(status)
    }

    // Bounded hints for the signed setup-opening UI; no status/error payloads.
    var accessWasDenied: Bool {
        [errSecAuthFailed, errSecInteractionNotAllowed, errSecInteractionRequired, errSecUserCanceled]
            .contains(where: { $0 == status })
    }
    var applicationDidNotMatch: Bool { aclFailure == .applicationMismatch }
    var itemAddWasDenied: Bool { stage == .itemAdd && accessWasDenied }

    var suffix: String {
        let code: String
        switch status {
        case nil: code = "unconfirmed" // A local invariant, not a Security API error.
        case errSecAuthFailed?, errSecInteractionNotAllowed?, errSecInteractionRequired?,
             errSecNotAvailable?, errSecInvalidKeychain?, errSecNoSuchKeychain?,
             errSecParam?, errSecItemNotFound?, errSecDuplicateItem?,
             errSecMissingEntitlement?, errSecUserCanceled?:
            code = String(status!)
        default: code = "other" // Never emit arbitrary OSStatus or Error payloads.
        }
        return stage.rawValue + ":" + code + (aclFailure.map { ":" + $0.rawValue } ?? "")
    }
}

/// Pure policy shared with fake-only tests; never performs a Keychain operation.
enum PilotStoreRules {
    static let service = "dev.tailgate.local-review.pilot.v1"
    enum Scope {
        case readiness, helper, reviewedHelper
        var service: String {
            switch self {
            case .readiness: return PilotStoreRules.service
            // Fresh namespace for the corrected helper identity/session build.
            // Never probe or fall back to earlier helper or legacy UI services.
            case .helper: return "dev.tailgate.local-review.authority.session.v2"
            case .reviewedHelper: return "dev.tailgate.local-review.authority.reviewed.v3"
            }
        }
    }
    static let maximumValueSize = 1_048_576
    static let authorizations: [String] = [kSecACLAuthorizationDecrypt, kSecACLAuthorizationDelete,
        kSecACLAuthorizationKeychainItemRead, kSecACLAuthorizationKeychainItemModify,
        kSecACLAuthorizationKeychainItemDelete, kSecACLAuthorizationChangeACL].map { $0 as String }

    struct ACLRule {
        let authorizations: [String]
        let applications: [Data]?
        let prompt: UInt16
    }

    enum AuthorizationKind: Equatable {
        case grants
        case metadata(PilotStoreDiagnostic.ACLFailure)
        case rejected(PilotStoreDiagnostic.ACLFailure)
    }

    static func classifyAuthorizations(_ tags: [String]) -> AuthorizationKind {
        guard !tags.isEmpty else { return .rejected(.authorizationsMissing) }
        let integrity = kSecACLAuthorizationIntegrity as String
        let partition = kSecACLAuthorizationPartitionID as String
        let names = Set(tags)
        if names.contains(kSecACLAuthorizationAny as String) { return .rejected(.wildcardAuthorization) }
        guard names.isSubset(of: Set(authorizations + [integrity, partition])) else {
            return .rejected(.unsupportedAuthorization)
        }
        if tags == [integrity] { return .metadata(.integrityMetadata) }
        if tags == [partition] { return .metadata(.partitionMetadata) }
        if names.contains(integrity) || names.contains(partition) { return .rejected(.mixedMetadata) }
        return .grants
    }

    static func restricted(_ rules: [ACLRule], to expected: Data) -> Bool {
        restrictionFailure(rules, to: expected) == nil
    }

    static func restrictionFailure(_ rules: [ACLRule], to expected: Data, persisted: Bool = false) -> PilotStoreDiagnostic.ACLFailure? {
        guard !expected.isEmpty else { return .expectedApplicationData }
        guard !rules.isEmpty else { return .missingRights }
        var covered = Set<String>()
        var metadata = Set<String>()
        for rule in rules {
            switch classifyAuthorizations(rule.authorizations) {
            case .grants: break
            case .metadata(let reason):
                // security(1): the partition list is an additional ACL restriction.
                // Accept only the singleton shape seen on the persisted file item;
                // neither OS entry ever contributes authorization coverage.
                guard persisted, rule.applications == nil, rule.prompt == 0,
                      metadata.insert(rule.authorizations[0]).inserted else { return reason }
                continue
            case .rejected(let reason): return reason
            }
            guard let apps = rule.applications else { return .applicationsMissing }
            guard apps.count == 1 else { return .applicationCount }
            guard apps == [expected] else { return .applicationMismatch }
            guard rule.prompt == 0 else { return .prompt }
            covered.formUnion(rule.authorizations)
        }
        if persisted {
            guard metadata.contains(kSecACLAuthorizationIntegrity as String) else { return .integrityMetadata }
            guard metadata.contains(kSecACLAuthorizationPartitionID as String) else { return .partitionMetadata }
        }
        return covered == Set(authorizations) ? nil : .missingRights
    }

    static func validateReadinessSlot(_ slot: String) throws {
        try validateScratch(slot: slot)
    }

    static func validateScratch(slot: String) throws {
        let prefix = "self-check-"
        guard slot.utf8.count == prefix.utf8.count + 36, slot.hasPrefix(prefix),
              let id = UUID(uuidString: String(slot.dropFirst(prefix.count))),
              slot == prefix + id.uuidString.lowercased() else { throw MacTrustError.invalidInput }
    }

    static func validate(slot: String, value: Data? = nil) throws {
        guard (1...128).contains(slot.utf8.count), slot.utf8.allSatisfy({
            (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || [45, 46, 95].contains($0)
        }), value.map({ !$0.isEmpty && $0.count <= maximumValueSize }) ?? true else { throw MacTrustError.invalidInput }
    }

    static func loginPath(home: String) throws -> String {
        guard home.hasPrefix("/"), home != "/", !home.utf8.contains(0),
              home.split(separator: "/", omittingEmptySubsequences: false).dropFirst().allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { throw MacTrustError.unavailable }
        return home + "/Library/Keychains/login.keychain-db"
    }

    @available(macOS, deprecated: 11.0, message: "Legacy Keychain query UI suppression, in addition to the scoped process guard.")
    static func query(slot: String, keychain: Any, scope: Scope = .readiness) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: scope.service, kSecAttrAccount as String: slot,
         kSecMatchSearchList as String: [keychain],
         kSecUseDataProtectionKeychain as String: false,
         kSecAttrSynchronizable as String: false,
         kSecUseAuthenticationUI as String: kSecUseAuthenticationUIFail]
    }

    static func check(_ status: OSStatus) throws {
        switch status {
        case errSecSuccess: return
        case errSecItemNotFound: throw MacTrustError.missing
        case errSecDuplicateItem: throw MacTrustError.replay
        default: throw MacTrustError.unavailable
        }
    }

    /// A child entry does not change a directory's identity or authorization.
    /// Permit only the observed +1 link-count delta when the caller has selected
    /// the immediate Keychains parent at the successful-add boundary. ACL equality
    /// and a freshly opened no-follow safe chain are checked by PilotLoginFile.
    static func sameProtectedParent(_ before: stat, _ after: stat, allowSingleChild: Bool) -> Bool {
        guard before.st_mode & S_IFMT == S_IFDIR, after.st_mode & S_IFMT == S_IFDIR,
              before.st_dev == after.st_dev, before.st_ino == after.st_ino,
              before.st_uid == after.st_uid, before.st_gid == after.st_gid,
              before.st_mode == after.st_mode else { return false }
        return before.st_nlink == after.st_nlink ||
            (allowSingleChild && after.st_nlink > before.st_nlink && after.st_nlink - before.st_nlink == 1)
    }

    static func safeMetadata(_ info: stat, directory: Bool, uid: uid_t) -> Bool {
        info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG) &&
        (info.st_uid == uid || (directory && info.st_uid == 0)) &&
        info.st_mode & 0o022 == 0 && (directory || (info.st_nlink == 1 && info.st_size > 0))
    }
}

/// Hold descriptors and verify every component, not just the final pathname.
/// Same-UID malicious software and a Keychain owner can still replace/roll back
/// the database; a legacy Keychain is not an anti-rollback or UID boundary.
final class PilotLoginFile {
    private var files: [(path: String, fd: Int32, info: stat, acl: Data)] = []

    init(path: String) throws {
        do {
            let components = ["/"] + path.split(separator: "/").map(String.init)
            var current = ""
            for (index, part) in components.enumerated() {
                current = index == 0 ? "/" : (current == "/" ? "/" + part : current + "/" + part)
                let directory = index < components.count - 1
                let flags = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (directory ? O_DIRECTORY : 0)
                let fd = files.last.map { openat($0.fd, part, flags) } ?? open("/", flags)
                guard fd >= 0 else { throw MacTrustError.unavailable }
                var info = stat()
                guard fstat(fd, &info) == 0, PilotStoreRules.safeMetadata(info, directory: directory, uid: getuid()) else {
                    Darwin.close(fd)
                    throw MacTrustError.unavailable
                }
                // Retain the validated filesystem ACL so the post-add child
                // allowance cannot hide a concurrent ACL change on its parent.
                let acl: Data
                do { acl = try checkACL(fd) }
                catch { Darwin.close(fd); throw error }
                files.append((current, fd, info, acl))
            }
            // Library and Keychains must belong to this account, not another user
            // or a root-owned substitute. Ancestors may legitimately be root-owned.
            guard files.count >= 4, files.suffix(4).allSatisfy({ $0.info.st_uid == getuid() }) else { throw MacTrustError.unavailable }
            try revalidate()
        } catch {
            closeFiles()
            throw error
        }
    }

    func closeFiles() {
        for file in files { Darwin.close(file.fd) }
        files.removeAll()
    }

    func revalidate(allowDatabaseReplacement: Bool = false, afterItemAdd: Bool = false) throws {
        if allowDatabaseReplacement {
            // Security atomically replaces the DB on ordinary item writes. Reopen
            // the complete no-follow chain and recheck file ownership, mode, link
            // count and filesystem ACL. Only a successful item add can create one
            // child in the immediate Keychains parent (native lock-file behavior).
            // Reads, pre-add checks and every other ancestor remain strict.
            guard let last = files.last else { throw MacTrustError.unavailable }
            let current = try PilotLoginFile(path: last.path)
            defer { current.closeFiles() }
            guard current.files.count == files.count else { throw MacTrustError.unavailable }
            let keychainsPath = String(last.path.dropLast("/login.keychain-db".count))
            for (before, after) in zip(files.dropLast(), current.files.dropLast()) {
                let allowChild = afterItemAdd && last.path.hasSuffix("/Library/Keychains/login.keychain-db") &&
                    before.path == keychainsPath
                guard PilotStoreRules.sameProtectedParent(before.info, after.info, allowSingleChild: allowChild),
                      before.acl == after.acl else { throw MacTrustError.unavailable }
            }
            return
        }
        for file in files {
            var now = stat()
            guard lstat(file.path, &now) == 0, now.st_dev == file.info.st_dev, now.st_ino == file.info.st_ino,
                  now.st_uid == file.info.st_uid, now.st_gid == file.info.st_gid,
                  now.st_mode == file.info.st_mode, now.st_nlink == file.info.st_nlink,
                  try checkACL(file.fd) == file.acl else { throw MacTrustError.unavailable }
        }
    }

    private func checkACL(_ fd: Int32) throws -> Data {
        errno = 0
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
            guard errno == ENOENT else { throw MacTrustError.unavailable }
            return Data()
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        let size = acl_size(acl)
        guard size > 0, size <= 65_536 else { throw MacTrustError.unavailable }
        var snapshot = Data(count: size)
        let copied = snapshot.withUnsafeMutableBytes { acl_copy_ext($0.baseAddress, acl, size) }
        guard copied == size else { throw MacTrustError.unavailable }
        var entry: acl_entry_t?
        var selector = Int32(ACL_FIRST_ENTRY.rawValue)
        while true {
            errno = 0
            let status = acl_get_entry(acl, selector, &entry)
            if status == -1, errno == EINVAL { return snapshot } // Darwin's end-of-list.
            guard status == 0, let entry else { throw MacTrustError.unavailable }
            selector = Int32(ACL_NEXT_ENTRY.rawValue)
            var tag = ACL_UNDEFINED_TAG
            guard acl_get_tag_type(entry, &tag) == 0 else { throw MacTrustError.unavailable }
            if tag == ACL_EXTENDED_DENY { continue }
            guard tag == ACL_EXTENDED_ALLOW else { throw MacTrustError.unavailable }
            var permissions: acl_permset_t?
            guard acl_get_permset(entry, &permissions) == 0, let permissions else { throw MacTrustError.unavailable }
            // Conservatively reject even owner-only mutation grants rather than
            // guessing at inherited/group ACL semantics. Read-only grants are OK.
            for bit in [ACL_WRITE_DATA, ACL_APPEND_DATA, ACL_DELETE, ACL_DELETE_CHILD,
                        ACL_WRITE_ATTRIBUTES, ACL_WRITE_EXTATTRIBUTES, ACL_WRITE_SECURITY, ACL_CHANGE_OWNER] {
                guard acl_get_perm_np(permissions, bit) == 0 else { throw MacTrustError.unavailable }
            }
        }
    }
}
