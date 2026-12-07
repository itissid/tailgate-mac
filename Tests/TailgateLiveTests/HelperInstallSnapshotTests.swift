import CryptoKit
import Darwin
import Foundation
import Testing
@testable import TailgateLive

/// Scratch filesystem + injected signature verifier only. No real installation,
/// process signing identity, certificates, Keychain, XPC or network is inspected.
struct HelperInstallSnapshotTests {
    private func manifest(_ change: [String: Any] = [:]) throws -> Data {
        var object: [String: Any] = [
            "version": 1, "generation": "00000000000000000001", "state": "ready",
            "ui_bundle_id": "dev.tailgate.local-review", "previous_ui_cdhash": NSNull(),
            "ui_cdhash": String(repeating: "a", count: 40),
            "certificate_sha256": String(repeating: "b", count: 64),
            "helper_bundle_id": "dev.tailgate.local-review.authority",
            "helper_relative_path": "Contents/XPCServices/TailgateAuthority.xpc/Contents/MacOS/TailgateAuthority",
            "helper_sha256": String(repeating: "c", count: 64),
            "helper_cdhash": String(repeating: "d", count: 40)
        ]
        object.merge(change) { _, new in new }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    @Test func newIndependentManifestHasExactlyInstallerSchema() throws {
        let parsed = try HelperInstallSnapshot.Manifest.parse(manifest())
        #expect(parsed.generation == "00000000000000000001")
        #expect(parsed.uiCDHash == String(repeating: "a", count: 40))
        let rotated = try HelperInstallSnapshot.Manifest.parse(manifest([
            "generation": "00000000000000000002", "previous_ui_cdhash": String(repeating: "e", count: 40)]))
        #expect(rotated.generation == "00000000000000000002")
        // A legacy install-pin is never authority for the new helper.
        let legacy = Data(("{\"version\":1,\"cdhash\":\"" + String(repeating: "a", count: 40) +
                           "\",\"certificate_sha256\":\"" + String(repeating: "b", count: 64) + "\"}").utf8)
        #expect(throws: HelperXPCFailure.untrusted) { try HelperInstallSnapshot.Manifest.parse(legacy) }
    }

    @Test func malformedBlockedUnknownAndAmbiguousManifestFailClosed() throws {
        let bad: [[String: Any]] = [
            ["version": true], ["version": 2], ["generation": "0" + String(repeating: "0", count: 19)],
            ["generation": "1"], ["generation": "18446744073709551616"], ["state": "blocked"],
            ["state": "other"], ["extra": "ignored?"], ["ui_bundle_id": "dev.other"],
            ["helper_bundle_id": "dev.other"], ["helper_relative_path": "../helper"],
            ["helper_sha256": String(repeating: "C", count: 64)], ["ui_cdhash": String(repeating: "g", count: 40)],
            ["previous_ui_cdhash": String(repeating: "e", count: 40)], ["generation": "00000000000000000002"],
            ["generation": "00000000000000000002", "previous_ui_cdhash": String(repeating: "a", count: 40)]
        ]
        for change in bad {
            let data = try manifest(change)
            #expect(throws: HelperXPCFailure.untrusted) { try HelperInstallSnapshot.Manifest.parse(data) }
        }
        let good = try manifest()
        let duplicate = Data((String(decoding: good.dropLast(), as: UTF8.self) + ",\"state\":\"ready\"}").utf8)
        let escapedAlias = Data(String(decoding: good, as: UTF8.self).replacingOccurrences(of: "ui_cdhash", with: "ui_\\u0063dhash").utf8)
        for data in [Data(), Data(repeating: 32, count: 4097), good + Data([0xff]), duplicate, escapedAlias] {
            #expect(throws: HelperXPCFailure.untrusted) { try HelperInstallSnapshot.Manifest.parse(data) }
        }
    }

    private func fixture(_ body: (String, HelperInstallSnapshot.Paths, HelperInstallSnapshot.Process) throws -> Void) throws {
        var template = Array("/private/tmp/TailgateSnapshotFixture.XXXXXXXX".utf8CString)
        guard let pointer = mkdtemp(&template) else { throw CocoaError(.fileWriteUnknown) }
        let home = String(cString: pointer)
        defer { try? FileManager.default.removeItem(atPath: home) }
        let paths = try HelperInstallSnapshot.Paths(home: home)
        let fm = FileManager.default
        for file in paths.requiredFiles {
            try fm.createDirectory(atPath: (file as NSString).deletingLastPathComponent, withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            try Data("synthetic executable or signature".utf8).write(to: URL(fileURLWithPath: file))
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file)
        }
        for (file, id, executable, kind) in [(paths.uiInfo, "dev.tailgate.local-review", "TailgateReview", "APPL"),
                                           (paths.helperInfo, "dev.tailgate.local-review.authority", "TailgateAuthority", "XPC!")] {
            let plist = ["CFBundleIdentifier": id, "CFBundleExecutable": executable, "CFBundlePackageType": kind]
            try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: URL(fileURLWithPath: file))
        }
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: paths.uiExecutable)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: paths.helperExecutable)
        let helperData = try Data(contentsOf: URL(fileURLWithPath: paths.helperExecutable))
        try manifest(["helper_sha256": helperData.sha256]).write(to: URL(fileURLWithPath: paths.manifest))
        let process = HelperInstallSnapshot.Process(role: .ui, bundle: paths.uiBundle, executable: paths.uiExecutable,
                                                  identifier: "dev.tailgate.local-review")
        try body(home, paths, process)
    }

    @Test func fixedLayoutPassesOnlyThroughInjectedVerifierAndBothRoles() throws {
        try fixture { home, paths, process in
            var verified = 0
            let value = try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { manifest, input in
                verified += 1
                #expect(manifest.generation == "00000000000000000001")
                #expect(input == paths)
            }
            #expect(verified == 1)
            #expect(value.helperBundleID == HelperXPCPin.Role.authority.rawValue)
            let helper = HelperInstallSnapshot.Process(role: .authority, bundle: paths.helperBundle,
                                                       executable: paths.helperExecutable, identifier: HelperXPCPin.Role.authority.rawValue)
            _ = try HelperInstallSnapshot.inspect(home: home, role: .authority, process: helper) { _, _ in verified += 1 }
            #expect(verified == 2)
        }
    }

    @Test func completeScratchLayoutCannotBypassActualSignatureChecks() throws {
        try fixture { home, _, process in
            // The shape/hash-only callback in other tests is not a credential.
            // Actual Security.framework validation rejects these invented files.
            #expect(throws: HelperXPCFailure.untrusted) {
                try HelperInstallSnapshot.verifiedSnapshot(home: home, role: .ui, process: process)
            }
        }
    }

    @Test func incorrectRoleExecutableAndHelperHashNeverReachVerifier() throws {
        try fixture { home, paths, process in
            var calls = 0
            for wrong in [HelperInstallSnapshot.Process(role: .authority, bundle: process.bundle, executable: process.executable, identifier: process.identifier),
                          .init(role: .ui, bundle: paths.uiBundle, executable: paths.helperExecutable, identifier: process.identifier),
                          .init(role: .ui, bundle: paths.uiBundle, executable: paths.uiExecutable, identifier: "dev.impostor")] {
                #expect(throws: HelperXPCFailure.untrusted) {
                    try HelperInstallSnapshot.inspect(home: home, role: .ui, process: wrong) { _, _ in calls += 1 }
                }
            }
            try Data("modified helper".utf8).write(to: URL(fileURLWithPath: paths.helperExecutable))
            #expect(throws: HelperXPCFailure.untrusted) {
                try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { _, _ in calls += 1 }
            }
            #expect(calls == 0)
        }
    }

    @Test func absentManifestUnsafeModesLinksOrExtraLayoutDeny() throws {
        for defect in ["missing", "mode", "symlink", "hardlink", "extra", "owner-mode", "plist"] {
            try fixture { home, paths, process in
                let fm = FileManager.default
                switch defect {
                case "missing": try fm.removeItem(atPath: paths.manifest)
                case "mode": try fm.setAttributes([.posixPermissions: 0o644], ofItemAtPath: paths.manifest)
                case "symlink":
                    try fm.moveItem(atPath: paths.helperExecutable, toPath: home + "/copy")
                    try fm.createSymbolicLink(atPath: paths.helperExecutable, withDestinationPath: home + "/copy")
                case "hardlink": try fm.linkItem(atPath: paths.helperExecutable, toPath: home + "/copy")
                case "extra": try Data().write(to: URL(fileURLWithPath: paths.uiBundle + "/unreviewed"))
                case "owner-mode": try fm.setAttributes([.posixPermissions: 0o777], ofItemAtPath: paths.uiBundle)
                default: try Data("not a plist".utf8).write(to: URL(fileURLWithPath: paths.helperInfo))
                }
                var calls = 0
                #expect(throws: HelperXPCFailure.untrusted) {
                    try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { _, _ in calls += 1 }
                }
                #expect(calls == 0)
            }
        }
    }

    @Test func manifestLocksBlockedStateAndVerifierFailureStayUntrusted() throws {
        for lock in [".helper-manifest-lock", ".install-lock"] {
            try fixture { home, paths, process in
                try FileManager.default.createDirectory(atPath: paths.pinDirectory + "/" + lock, withIntermediateDirectories: false)
                #expect(throws: HelperXPCFailure.untrusted) {
                    try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { _, _ in Issue.record("Verifier ran behind lock") }
                }
            }
        }
        try fixture { home, _, process in
            #expect(throws: HelperXPCFailure.untrusted) {
                try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { _, _ in throw CocoaError(.fileReadUnknown) }
            }
        }
    }

    @Test func cutoverOrLateLockDuringSignatureVerificationIsRejected() throws {
        for change in ["lock", "generation", "helper"] {
            try fixture { home, paths, process in
                #expect(throws: HelperXPCFailure.untrusted) {
                    try HelperInstallSnapshot.inspect(home: home, role: .ui, process: process) { _, _ in
                        switch change {
                        case "lock": try FileManager.default.createDirectory(atPath: paths.pinDirectory + "/.helper-manifest-lock", withIntermediateDirectories: false)
                        case "generation": try manifest(["generation": "00000000000000000002", "previous_ui_cdhash": String(repeating: "e", count: 40)]).write(to: URL(fileURLWithPath: paths.manifest))
                        default: try Data("tampered".utf8).write(to: URL(fileURLWithPath: paths.helperExecutable))
                        }
                    }
                }
            }
        }
    }
}

private extension Data {
    var sha256: String { SHA256.hash(data: self).map { String(format: "%02x", $0) }.joined() }
}
