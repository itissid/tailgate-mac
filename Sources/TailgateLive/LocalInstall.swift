import CryptoKit
import Darwin
import Foundation
import Security

/// Exact local-review identity, NOT production authority or same-UID isolation.
/// An operator independently provisions the public certificate SHA256 and build
/// CDHash in ~/Library/Application Support/TailgateLocal/install-pin.json. Never
/// bootstrap this file from the app being checked. Its user-managed integrity is
/// an assumption: the same UID can replace both it and the application.
@MainActor public enum LocalInstall {
    private static let identifier = "dev.tailgate.local-review"
    private static let maximumPin = 1024
    private struct Pin {
        let certificateSHA256: String
        let cdhash: String
    }
    private static var failure: MacTrustError { .untrustedApplication }

    public static func validate() throws {
        guard getuid() != 0, getuid() == geteuid(), getgid() == getegid(),
              !["SUDO_UID", "SUDO_USER", "SUDO_COMMAND"].contains(where: { name in name.withCString { getenv($0) != nil } }),
              let account = getpwuid(getuid()) else { throw failure }
        var console = stat()
        guard stat("/dev/console", &console) == 0, console.st_uid == getuid() else { throw failure }
        let home = URL(fileURLWithPath: String(cString: account.pointee.pw_dir), isDirectory: true)
        let pin = try readPin(home: home)
        let app = home.appendingPathComponent("Applications/Tailgate Local Review.app", isDirectory: true)
        let executable = app.appendingPathComponent("Contents/MacOS/TailgateReview")
        guard Bundle.main.bundleURL.path == app.path,
              Bundle.main.executableURL?.path == executable.path,
              Bundle.main.bundleIdentifier == identifier,
              Bundle.main.object(forInfoDictionaryKey: "CFBundleExecutable") as? String == "TailgateReview" else { throw failure }
        var process = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.size
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        guard sysctl(&mib, UInt32(mib.count), &process, &size, nil, 0) == 0,
              process.kp_proc.p_flag & P_TRACED == 0 else { throw failure }
        let directory = try openDirectory(app)
        defer { close(directory) }
        var entries = 0
        try checkTree(directory, entries: &entries)
        for name in ["embedded.provisionprofile", "embedded.mobileprovision"] {
            var info = stat()
            errno = 0
            guard lstat(app.appendingPathComponent("Contents/" + name).path, &info) == -1,
                  errno == ENOENT else { throw failure }
        }
        var running: SecCode?
        var runningStatic: SecStaticCode?
        var installed: SecStaticCode?
        var installedExecutable: SecStaticCode?
        guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
              SecCodeCopyStaticCode(running, [], &runningStatic) == errSecSuccess, let runningStatic,
              SecStaticCodeCreateWithPath(app as CFURL, [], &installed) == errSecSuccess, let installed,
              SecStaticCodeCreateWithPath(executable as CFURL, [], &installedExecutable) == errSecSuccess,
              let installedExecutable else { throw failure }
        // Each code object independently matches the external pin. Do not infer a
        // trusted certificate or a build identifier from Bundle.main metadata.
        let runningValues = try signingInfo(runningStatic, pin: pin, executable: executable)
        let certificate = try leaf(runningValues, pin: pin)
        let sha1 = Insecure.SHA1.hash(data: certificate).map { String(format: "%02x", $0) }.joined()
        // Security's certificate equality syntax uses SHA1; the independently
        // pinned SHA256 was checked above, so this is not a SHA1 trust anchor.
        let text = "identifier \"\(identifier)\" and certificate leaf = H\"\(sha1)\""
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString((text + " and cdhash H\"\(pin.cdhash)\"") as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(running, SecCSFlags(rawValue: kSecCSStrictValidate), requirement) == errSecSuccess else { throw failure }
        for code in [runningStatic, installed, installedExecutable] {
            let values = try signingInfo(code, pin: pin, executable: executable)
            guard try leaf(values, pin: pin) == certificate,
                  SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures), requirement) == errSecSuccess else { throw failure }
            // Inspect the actual displayed DR, not just whether a weaker signature
            // happens to satisfy our separate verification requirement.
            var designated: SecRequirement?
            var displayed: CFString?
            guard SecCodeCopyDesignatedRequirement(code, [], &designated) == errSecSuccess, let designated,
                  SecRequirementCopyString(designated, [], &displayed) == errSecSuccess,
                  let displayed, (displayed as String).lowercased() == text.lowercased() else { throw failure }
        }
    }

    private static func signingInfo(_ code: SecStaticCode, pin: Pin, executable: URL) throws -> [String: Any] {
        var result: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &result) == errSecSuccess,
              let values = result as? [String: Any],
              values[kSecCodeInfoIdentifier as String] as? String == identifier,
              let main = values[kSecCodeInfoMainExecutable as String] as? URL, main.path == executable.path,
              let flags = values[kSecCodeInfoFlags as String] as? UInt32,
              flags & 0x10000 != 0, flags & 2 == 0,
              let hash = values[kSecCodeInfoUnique as String] as? Data,
              hash.count == 20, hex(hash) == pin.cdhash,
              values[kSecCodeInfoTeamIdentifier as String] == nil,
              values[kSecCodeInfoEntitlements as String] == nil,
              (values[kSecCodeInfoEntitlementsDict as String] as? [String: Any] ?? [:]).isEmpty else { throw failure }
        return values
    }

    private static func leaf(_ values: [String: Any], pin: Pin) throws -> Data {
        guard let certificates = values[kSecCodeInfoCertificates as String] as? [SecCertificate],
              certificates.count == 1 else { throw failure }
        let der = SecCertificateCopyData(certificates[0]) as Data
        guard !der.isEmpty, der.count <= 16384,
              hex(Data(SHA256.hash(data: der))) == pin.certificateSHA256 else { throw failure }
        return der
    }

    private static func hex(_ bytes: Data) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func readPin(home: URL) throws -> Pin {
        let parent = home.appendingPathComponent("Library/Application Support/TailgateLocal", isDirectory: true)
        let directory = try openDirectory(parent, privateMode: true)
        defer { close(directory) }
        let fd = openat(directory, "install-pin.json", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw failure }
        defer { close(fd) }
        let before = try checkedInfo(fd, owned: true)
        guard before.st_size > 0, before.st_size <= maximumPin else { throw failure }
        var bytes = [UInt8](repeating: 0, count: Int(before.st_size) + 1)
        var count = 0
        while count < bytes.count {
            let amount = bytes.withUnsafeMutableBytes { buffer in
                Darwin.read(fd, buffer.baseAddress!.advanced(by: count), buffer.count - count)
            }
            guard amount >= 0 else { throw failure }
            if amount == 0 { break }
            count += amount
        }
        let after = try checkedInfo(fd, owned: true)
        guard count == Int(before.st_size), before.st_ino == after.st_ino,
              before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else { throw failure }
        let data = Data(bytes.prefix(count))
        guard let source = String(data: data, encoding: .utf8) else { throw failure }
        // Restrict JSON tokens as well as its decoded shape: Foundation otherwise
        // silently accepts duplicate keys and coerces numeric/boolean versions.
        let pair = #"(?:"version"\s*:\s*1|"certificate_sha256"\s*:\s*"[0-9a-fA-F]{64}"|"cdhash"\s*:\s*"[0-9a-fA-F]{40}")"#
        let pattern = #"\A\s*\{\s*"# + pair + #"(?:\s*,\s*"# + pair + #"){2}\s*\}\s*\z"#
        guard source.range(of: pattern, options: .regularExpression) != nil,
              let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(value.keys) == ["version", "certificate_sha256", "cdhash"],
              let certificate = value["certificate_sha256"] as? String,
              let cdhash = value["cdhash"] as? String else { throw failure }
        return Pin(certificateSHA256: certificate.lowercased(), cdhash: cdhash.lowercased())
    }

    private static func openDirectory(_ url: URL, privateMode: Bool = false) throws -> Int32 {
        guard url.path.hasPrefix("/"), !url.pathComponents.contains("..") else { throw failure }
        var fd = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw failure }
        do {
            _ = try checkedInfo(fd, directory: true)
            for (index, part) in url.pathComponents.dropFirst().enumerated() {
                let child = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
                guard child >= 0 else { throw failure }
                close(fd)
                fd = child
                let last = index == url.pathComponents.count - 2
                let info = try checkedInfo(fd, directory: true, owned: last)
                if last && privateMode && info.st_mode & 0o7777 != 0o700 { throw failure }
            }
            return fd
        } catch {
            close(fd)
            throw failure
        }
    }

    private static func checkedInfo(_ fd: Int32, directory: Bool = false, owned: Bool = false) throws -> stat {
        var info = stat()
        guard fstat(fd, &info) == 0,
              info.st_mode & S_IFMT == (directory ? S_IFDIR : S_IFREG),
              owned ? info.st_uid == getuid() : (info.st_uid == 0 || info.st_uid == getuid()),
              info.st_mode & 0o7022 == 0,
              directory || info.st_nlink == 1 else { throw failure }
        try safeACL(fd)
        return info
    }

    private static func safeACL(_ fd: Int32) throws {
        errno = 0
        guard let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) else {
            guard errno == ENOENT else { throw failure }
            return
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        var selector = ACL_FIRST_ENTRY
        while true {
            errno = 0
            let result = acl_get_entry(acl, Int32(selector.rawValue), &entry)
            if result == -1 {
                guard errno == EINVAL else { throw failure }
                return
            }
            var tag = ACL_UNDEFINED_TAG
            guard result == 0, let entry, acl_get_tag_type(entry, &tag) == 0,
                  tag == ACL_EXTENDED_DENY else { throw failure }
            selector = ACL_NEXT_ENTRY
        }
    }

    private static func checkTree(_ fd: Int32, entries: inout Int) throws {
        _ = try checkedInfo(fd, directory: true, owned: true)
        let duplicate = dup(fd)
        guard duplicate >= 0 else { throw failure }
        guard let stream = fdopendir(duplicate) else { close(duplicate); throw failure }
        defer { closedir(stream) }
        while true {
            errno = 0
            guard let item = readdir(stream) else {
                guard errno == 0 else { throw failure }
                break
            }
            let name = withUnsafePointer(to: &item.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: Int(MAXNAMLEN) + 1) { String(cString: $0) }
            }
            if name == "." || name == ".." { continue }
            entries += 1
            guard entries <= 4096 else { throw failure }
            var info = stat()
            guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else { throw failure }
            let isDirectory = info.st_mode & S_IFMT == S_IFDIR
            let child = openat(fd, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC | (isDirectory ? O_DIRECTORY : 0))
            guard child >= 0 else { throw failure }
            defer { close(child) }
            _ = try checkedInfo(child, directory: isDirectory, owned: true)
            if isDirectory { try checkTree(child, entries: &entries) }
        }
    }
}
