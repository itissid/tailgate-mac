import CryptoKit
import Darwin
import Foundation
import Security

/// Local no-fee helper installation only. The new manifest is independent of the
/// legacy single-executable install pin. Missing installation evidence denies.
/// Ownership/descriptor checks do not authenticate against a malicious same UID,
/// and a complete account rollback remains outside this pilot's guarantees.
public enum HelperInstallSnapshot {
    /// No path, certificate, generation or peer-supplied pin override is exposed.
    public static func source(for role: HelperXPCPin.Role) -> HelperXPCSnapshotSource {
        { try read(for: role) }
    }

    public static func read(for role: HelperXPCPin.Role) throws -> HelperXPCSnapshot {
        do {
            let home = try accountHome()
            var console = stat()
            guard stat("/dev/console", &console) == 0, console.st_uid == getuid(),
                  let executable = Bundle.main.executableURL?.path,
                  let identifier = Bundle.main.bundleIdentifier else { throw HelperXPCFailure.untrusted }
            let process = Process(role: role, bundle: Bundle.main.bundleURL.path,
                                  executable: executable, identifier: identifier)
            return try verifiedSnapshot(home: home, role: role, process: process)
        } catch { throw HelperXPCFailure.untrusted }
    }

    // Internal offline seams. They cannot be selected by an IPC request, runtime
    // flag, environment variable or production source() caller.
    // This internal path admits only the same full code checks as production.
    // A scratch signed integration runner can exercise them without deploying to
    // the operator's fixed Applications path. No IPC/flag can select this path.
    static func verifiedSnapshot(home: String, role: HelperXPCPin.Role, process: Process) throws -> HelperXPCSnapshot {
        var snapshot: HelperXPCSnapshot?
        _ = try inspect(home: home, role: role, process: process) { manifest, paths in
            // Extract each public leaf only after comparing it to the external
            // SHA256 pin. The embedded certificate is not its own trust root.
            let ui = try verifyArtifact(bundle: paths.uiBundle, executable: paths.uiExecutable,
                                        role: .ui, manifest: manifest)
            let authority = try verifyArtifact(bundle: paths.helperBundle, executable: paths.helperExecutable,
                                               role: .authority, manifest: manifest)
            guard ui.certificateSHA256 == authority.certificateSHA256 else { throw HelperXPCFailure.untrusted }
            try verifyRunning(role == .ui ? ui : authority, executable: process.executable)
            snapshot = try HelperXPCSnapshot(generation: manifest.generation, ui: ui, authority: authority)
        }
        guard let snapshot else { throw HelperXPCFailure.untrusted }
        return snapshot
    }

    struct Process {
        let role: HelperXPCPin.Role
        let bundle: String
        let executable: String
        let identifier: String
    }

    struct Paths: Equatable {
        let home: String
        let pinDirectory: String
        let manifest: String
        let uiBundle: String
        let uiExecutable: String
        let uiInfo: String
        let helperBundle: String
        let helperExecutable: String
        let helperInfo: String
        let requiredFiles: [String]
        let appFiles: Set<String>
        let appDirectories: Set<String>

        init(home: String) throws {
            guard home.hasPrefix("/"), home != "/", !home.utf8.contains(0),
                  home.split(separator: "/", omittingEmptySubsequences: false).dropFirst()
                    .allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".." }) else { throw HelperXPCFailure.untrusted }
            self.home = home
            pinDirectory = home + "/Library/Application Support/TailgateLocal"
            manifest = pinDirectory + "/helper-manifest.json"
            uiBundle = home + "/Applications/Tailgate Local Review.app"
            uiExecutable = uiBundle + "/Contents/MacOS/TailgateReview"
            uiInfo = uiBundle + "/Contents/Info.plist"
            helperBundle = uiBundle + "/Contents/XPCServices/TailgateAuthority.xpc"
            helperExecutable = helperBundle + "/Contents/MacOS/TailgateAuthority"
            helperInfo = helperBundle + "/Contents/Info.plist"
            appFiles = [uiExecutable, uiInfo, uiBundle + "/Contents/_CodeSignature/CodeResources",
                        helperExecutable, helperInfo, helperBundle + "/Contents/_CodeSignature/CodeResources"]
            appDirectories = [uiBundle, uiBundle + "/Contents", uiBundle + "/Contents/MacOS",
                              uiBundle + "/Contents/_CodeSignature", uiBundle + "/Contents/XPCServices",
                              helperBundle, helperBundle + "/Contents", helperBundle + "/Contents/MacOS",
                              helperBundle + "/Contents/_CodeSignature"]
            requiredFiles = Array(appFiles).sorted() + [manifest]
        }
    }

    struct Manifest: Equatable {
        let generation: String
        let uiCDHash: String
        let previousUICDHash: String?
        let certificateSHA256: String
        let helperBundleID: String
        let helperSHA256: String
        let helperCDHash: String

        static func parse(_ data: Data) throws -> Self {
            guard (1...4096).contains(data.count), data.allSatisfy({ $0 < 128 }),
                  let source = String(data: data, encoding: .ascii) else { throw HelperXPCFailure.untrusted }
            // Match JSON tokens before Foundation decoding: duplicates, escaped
            // aliases, bool-as-number coercion and unknown keys cannot be hidden.
            let entries = [
                #""version"\s*:\s*1"#,
                #""generation"\s*:\s*"[0-9]{20}""#,
                #""state"\s*:\s*"(?:ready|blocked)""#,
                #""ui_bundle_id"\s*:\s*"dev\.tailgate\.local-review""#,
                #""previous_ui_cdhash"\s*:\s*(?:null|"[0-9a-f]{40}")"#,
                #""ui_cdhash"\s*:\s*"[0-9a-f]{40}""#,
                #""certificate_sha256"\s*:\s*"[0-9a-f]{64}""#,
                #""helper_bundle_id"\s*:\s*"dev\.tailgate\.local-review\.authority""#,
                #""helper_relative_path"\s*:\s*"Contents/XPCServices/TailgateAuthority\.xpc/Contents/MacOS/TailgateAuthority""#,
                #""helper_sha256"\s*:\s*"[0-9a-f]{64}""#,
                #""helper_cdhash"\s*:\s*"[0-9a-f]{40}""#
            ]
            let pair = "(?:" + entries.joined(separator: "|") + ")"
            let pattern = #"\A\s*\{\s*"# + pair + #"(?:\s*,\s*"# + pair + #"){10}\s*\}\s*\z"#
            guard source.range(of: pattern, options: .regularExpression) != nil,
                  let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any], object.count == 11,
                  object["state"] as? String == "ready",
                  let generation = object["generation"] as? String,
                  let number = UInt64(generation), number > 0,
                  let ui = object["ui_cdhash"] as? String,
                  let certificate = object["certificate_sha256"] as? String,
                  let helperID = object["helper_bundle_id"] as? String,
                  let helperSHA = object["helper_sha256"] as? String,
                  let helperCD = object["helper_cdhash"] as? String else { throw HelperXPCFailure.untrusted }
            let previous = object["previous_ui_cdhash"] as? String
            guard (number == 1) == (object["previous_ui_cdhash"] is NSNull), previous != ui else { throw HelperXPCFailure.untrusted }
            return .init(generation: generation, uiCDHash: ui, previousUICDHash: previous,
                         certificateSHA256: certificate, helperBundleID: helperID,
                         helperSHA256: helperSHA, helperCDHash: helperCD)
        }
    }

    /// Structural checks share the real descriptor reader; tests replace only
    /// code verification and supply a scratch account tree, never real app paths.
    @discardableResult static func inspect(home: String, role: HelperXPCPin.Role, process: Process,
                                           verify: (Manifest, Paths) throws -> Void) throws -> Manifest {
        do {
            let paths = try Paths(home: home)
            let expectedBundle = role == .ui ? paths.uiBundle : paths.helperBundle
            let expectedExecutable = role == .ui ? paths.uiExecutable : paths.helperExecutable
            guard process.role == role, process.bundle == expectedBundle, process.executable == expectedExecutable,
                  process.identifier == role.rawValue else { throw HelperXPCFailure.untrusted }
            let lease = Lease()
            defer { lease.closeFiles() }
            let homeDirectory = try lease.directory(home, privateMode: false)
            defer { Darwin.close(homeDirectory) }
            let pinDirectory = try lease.directory(paths.pinDirectory, privateMode: true)
            defer { Darwin.close(pinDirectory) }
            try noLocks(pinDirectory)
            let manifestBytes = try lease.read(paths.manifest, maximum: 4096, privateMode: true)
            let manifest = try Manifest.parse(manifestBytes)
            try lease.tree(paths.uiBundle, files: paths.appFiles, directories: paths.appDirectories)
            try verifyInfo(lease.read(paths.uiInfo, maximum: 16_384), role: .ui, executable: "TailgateReview", kind: "APPL")
            try verifyInfo(lease.read(paths.helperInfo, maximum: 16_384), role: .authority, executable: "TailgateAuthority", kind: "XPC!")
            guard access(paths.uiExecutable, X_OK) == 0, access(paths.helperExecutable, X_OK) == 0,
                  hex(SHA256.hash(data: try lease.read(paths.helperExecutable, maximum: 128 * 1024 * 1024))) == manifest.helperSHA256 else {
                throw HelperXPCFailure.untrusted
            }
            try verify(manifest, paths)
            try lease.revalidate()
            // Another installer generation/lock cannot be mistaken for the one
            // whose code was verified. This is fail-closed observation, not a lock
            // against hostile same-account writers or OS-wide atomicity claim.
            guard try lease.read(paths.manifest, maximum: 4096, privateMode: true) == manifestBytes else { throw HelperXPCFailure.untrusted }
            try noLocks(pinDirectory)
            try lease.tree(paths.uiBundle, files: paths.appFiles, directories: paths.appDirectories)
            try lease.revalidate()
            return manifest
        } catch { throw HelperXPCFailure.untrusted }
    }

    private static func verifyInfo(_ data: Data, role: HelperXPCPin.Role, executable: String, kind: String) throws {
        guard let value = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              value["CFBundleIdentifier"] as? String == role.rawValue,
              value["CFBundleExecutable"] as? String == executable,
              value["CFBundlePackageType"] as? String == kind else { throw HelperXPCFailure.untrusted }
    }

    private static func verifyArtifact(bundle: String, executable: String, role: HelperXPCPin.Role,
                                       manifest: Manifest) throws -> HelperXPCPin {
        let cdhash = role == .ui ? manifest.uiCDHash : manifest.helperCDHash
        var pin: HelperXPCPin?
        for path in [bundle, executable] {
            var code: SecStaticCode?
            guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess,
                  let code else { throw HelperXPCFailure.untrusted }
            let information = try signingInfo(code, role: role, executable: executable, cdhash: cdhash)
            let certificate = try pinnedCertificate(information, sha256: manifest.certificateSHA256)
            let current = try HelperXPCPin(role: role, certificateDER: certificate,
                                          certificateSHA256: manifest.certificateSHA256, cdhash: cdhash)
            let requirement = try compiled(current.requirement)
            guard SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures), requirement) == errSecSuccess else {
                throw HelperXPCFailure.untrusted
            }
            var designated: SecRequirement?, text: CFString?
            let leaf = hex(Insecure.SHA1.hash(data: certificate))
            let expected = "identifier \"\(role.rawValue)\" and certificate leaf = H\"\(leaf)\""
            guard SecCodeCopyDesignatedRequirement(code, [], &designated) == errSecSuccess, let designated,
                  SecRequirementCopyString(designated, [], &text) == errSecSuccess,
                  let text, (text as String).lowercased() == expected.lowercased(), pin == nil || pin == current else {
                throw HelperXPCFailure.untrusted
            }
            pin = current
        }
        guard let pin else { throw HelperXPCFailure.untrusted }
        return pin
    }

    private static func verifyRunning(_ pin: HelperXPCPin, executable: String) throws {
        var process = kinfo_proc(), size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, UInt32(mib.count), &process, &size, nil, 0) == 0,
              process.kp_proc.p_flag & P_TRACED == 0 else { throw HelperXPCFailure.untrusted }
        var running: SecCode?, code: SecStaticCode?
        guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
              SecCodeCopyStaticCode(running, [], &code) == errSecSuccess, let code else { throw HelperXPCFailure.untrusted }
        let values = try signingInfo(code, role: pin.role, executable: executable, cdhash: pin.cdhash)
        _ = try pinnedCertificate(values, sha256: pin.certificateSHA256)
        guard SecCodeCheckValidity(running, SecCSFlags(rawValue: kSecCSStrictValidate), try compiled(pin.requirement)) == errSecSuccess else {
            throw HelperXPCFailure.untrusted
        }
    }

    private static func signingInfo(_ code: SecStaticCode, role: HelperXPCPin.Role, executable: String,
                                    cdhash: String) throws -> [String: Any] {
        var result: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &result) == errSecSuccess,
              let value = result as? [String: Any], value[kSecCodeInfoIdentifier as String] as? String == role.rawValue,
              (value[kSecCodeInfoMainExecutable as String] as? URL)?.path == executable,
              let flags = value[kSecCodeInfoFlags as String] as? UInt32, flags & 0x10000 != 0, flags & 2 == 0,
              let digest = value[kSecCodeInfoUnique as String] as? Data, digest.count == 20, hex(digest) == cdhash,
              value[kSecCodeInfoTeamIdentifier as String] == nil, value[kSecCodeInfoEntitlements as String] == nil,
              (value[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]).isEmpty else { throw HelperXPCFailure.untrusted }
        return value
    }

    private static func pinnedCertificate(_ information: [String: Any], sha256: String) throws -> Data {
        guard let certs = information[kSecCodeInfoCertificates as String] as? [SecCertificate], certs.count == 1 else { throw HelperXPCFailure.untrusted }
        let data = SecCertificateCopyData(certs[0]) as Data
        guard (1...16_384).contains(data.count), hex(SHA256.hash(data: data)) == sha256 else { throw HelperXPCFailure.untrusted }
        return data
    }

    private static func compiled(_ text: String) throws -> SecRequirement {
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { throw HelperXPCFailure.untrusted }
        return requirement
    }
    private static func hex<T: Sequence>(_ bytes: T) -> String where T.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
    private static func noLocks(_ directory: Int32) throws {
        for name in [".helper-manifest-lock", ".install-lock"] {
            var value = stat()
            errno = 0
            guard fstatat(directory, name, &value, AT_SYMLINK_NOFOLLOW) == -1, errno == ENOENT else { throw HelperXPCFailure.untrusted }
        }
    }
    private static func accountHome() throws -> String {
        guard getuid() != 0, getuid() == geteuid(), getgid() == getegid(),
              !["SUDO_UID", "SUDO_USER", "SUDO_COMMAND"].contains(where: { name in name.withCString { getenv($0) != nil } }) else {
            throw HelperXPCFailure.untrusted
        }
        var record = passwd(), found: UnsafeMutablePointer<passwd>?
        var storage = [CChar](repeating: 0, count: 65_536)
        return try storage.withUnsafeMutableBufferPointer { bytes in
            guard getpwuid_r(getuid(), &record, bytes.baseAddress, bytes.count, &found) == 0,
                  found != nil, record.pw_uid == getuid(), let home = record.pw_dir else { throw HelperXPCFailure.untrusted }
            return String(cString: home)
        }
    }

    private final class Lease {
        private var files: [(path: String, fd: Int32, info: stat)] = []
        func closeFiles() { for file in files { Darwin.close(file.fd) }; files.removeAll() }

        func directory(_ path: String, privateMode: Bool = false) throws -> Int32 {
            var fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw HelperXPCFailure.untrusted }
            do {
                _ = try check(fd, directory: true, owned: false)
                let parts = path.split(separator: "/").map(String.init)
                var current = ""
                for (index, part) in parts.enumerated() {
                    let child = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                    guard child >= 0 else { throw HelperXPCFailure.untrusted }
                    Darwin.close(fd); fd = child
                    current += "/" + part
                    let last = index == parts.count - 1
                    let info = try check(fd, directory: true, owned: last, stickyScratch: current == "/private/tmp")
                    if last && privateMode && info.st_mode & 0o7777 != 0o700 { throw HelperXPCFailure.untrusted }
                    try hold(path: current, fd: fd, info: info)
                }
                return fd
            } catch { Darwin.close(fd); throw error }
        }

        func read(_ path: String, maximum: Int, privateMode: Bool = false) throws -> Data {
            let parent = try directory((path as NSString).deletingLastPathComponent)
            defer { Darwin.close(parent) }
            let fd = openat(parent, (path as NSString).lastPathComponent, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw HelperXPCFailure.untrusted }
            defer { Darwin.close(fd) }
            let before = try check(fd, directory: false, owned: true)
            guard before.st_size > 0, before.st_size <= maximum,
                  !privateMode || before.st_mode & 0o7777 == 0o600 else { throw HelperXPCFailure.untrusted }
            var data = Data(), buffer = [UInt8](repeating: 0, count: min(maximum + 1, 65_536))
            while data.count <= maximum {
                let n = Darwin.read(fd, &buffer, min(buffer.count, maximum + 1 - data.count))
                guard n >= 0 else { throw HelperXPCFailure.untrusted }
                if n == 0 { break }
                data.append(contentsOf: buffer.prefix(n))
            }
            let after = try check(fd, directory: false, owned: true)
            guard data.count == before.st_size, same(before, after) else { throw HelperXPCFailure.untrusted }
            try hold(path: path, fd: fd, info: after)
            return data
        }

        func tree(_ path: String, files allowedFiles: Set<String>, directories allowedDirectories: Set<String>) throws {
            let fd = try directory(path)
            defer { Darwin.close(fd) }
            guard allowedDirectories.contains(path) else { throw HelperXPCFailure.untrusted }
            let duplicate = dup(fd)
            guard duplicate >= 0 else { throw HelperXPCFailure.untrusted }
            guard let stream = fdopendir(duplicate) else { Darwin.close(duplicate); throw HelperXPCFailure.untrusted }
            defer { closedir(stream) }
            var found = Set<String>()
            while true {
                errno = 0
                guard let entry = readdir(stream) else { guard errno == 0 else { throw HelperXPCFailure.untrusted }; break }
                let name = withUnsafePointer(to: &entry.pointee.d_name) {
                    $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
                }
                if name == "." || name == ".." { continue }
                let child = path + "/" + name
                guard found.insert(child).inserted, found.count <= 16 else { throw HelperXPCFailure.untrusted }
                if allowedDirectories.contains(child) { try tree(child, files: allowedFiles, directories: allowedDirectories) }
                else if allowedFiles.contains(child) { _ = try read(child, maximum: 128 * 1024 * 1024) }
                else { throw HelperXPCFailure.untrusted }
            }
            let expected = Set(allowedFiles.union(allowedDirectories).filter { ($0 as NSString).deletingLastPathComponent == path })
            guard found == expected else { throw HelperXPCFailure.untrusted }
        }

        private func hold(path: String, fd: Int32, info: stat) throws {
            if let existing = files.first(where: { $0.path == path }) {
                guard same(existing.info, info) else { throw HelperXPCFailure.untrusted }
                return
            }
            let held = dup(fd)
            guard held >= 0 else { throw HelperXPCFailure.untrusted }
            files.append((path, held, info))
        }

        func revalidate() throws {
            for file in files {
                var named = stat(), held = stat()
                guard lstat(file.path, &named) == 0, fstat(file.fd, &held) == 0,
                      same(file.info, named), same(file.info, held) else { throw HelperXPCFailure.untrusted }
                try safeACL(file.fd)
            }
        }
        private func same(_ lhs: stat, _ rhs: stat) -> Bool {
            guard lhs.st_dev == rhs.st_dev, lhs.st_ino == rhs.st_ino, lhs.st_uid == rhs.st_uid, lhs.st_gid == rhs.st_gid,
                  lhs.st_mode == rhs.st_mode else { return false }
            // Unrelated directory entries (for example a new sibling in /Users)
            // may change. The complete app tree and install locks are rechecked.
            if lhs.st_mode & S_IFMT == S_IFDIR { return true }
            return lhs.st_nlink == rhs.st_nlink && lhs.st_size == rhs.st_size &&
                lhs.st_mtimespec.tv_sec == rhs.st_mtimespec.tv_sec && lhs.st_mtimespec.tv_nsec == rhs.st_mtimespec.tv_nsec &&
                lhs.st_ctimespec.tv_sec == rhs.st_ctimespec.tv_sec && lhs.st_ctimespec.tv_nsec == rhs.st_ctimespec.tv_nsec
        }
        private func check(_ fd: Int32, directory: Bool, owned: Bool, stickyScratch: Bool = false) throws -> stat {
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
                  owned ? info.st_uid == getuid() : (info.st_uid == getuid() || info.st_uid == 0),
                  directory || info.st_nlink == 1 else { throw HelperXPCFailure.untrusted }
            if stickyScratch {
                guard info.st_uid == 0, info.st_mode & 0o7777 == 0o1777 else { throw HelperXPCFailure.untrusted }
            } else { guard info.st_mode & 0o7022 == 0 else { throw HelperXPCFailure.untrusted } }
            try safeACL(fd)
            return info
        }
        private func safeACL(_ fd: Int32) throws {
            errno = 0
            guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
                guard errno == ENOENT else { throw HelperXPCFailure.untrusted }
                return
            }
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            var item: acl_entry_t?, selector = Int32(ACL_FIRST_ENTRY.rawValue)
            while true {
                errno = 0
                let result = acl_get_entry(acl, selector, &item)
                if result == -1 { guard errno == EINVAL else { throw HelperXPCFailure.untrusted }; return }
                var tag = ACL_UNDEFINED_TAG
                guard result == 0, let item, acl_get_tag_type(item, &tag) == 0, tag == ACL_EXTENDED_DENY else {
                    throw HelperXPCFailure.untrusted
                }
                selector = Int32(ACL_NEXT_ENTRY.rawValue)
            }
        }
    }
}
