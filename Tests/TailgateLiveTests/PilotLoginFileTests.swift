import Darwin
import Foundation
import Testing
@testable import TailgateLive

/// Harmless filesystem fixtures only: the .db is dummy bytes, never opened by
/// Security, with no Keychain, application, signer or credentials involved.
@Suite(.serialized) struct PilotLoginFileTests {
    private func fixture(_ body: (String) throws -> Void) throws {
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
            .appendingPathComponent(".build/pilot-lease-" + UUID().uuidString.lowercased())
        defer { try? FileManager.default.removeItem(at: root) }
        let parent = root.appendingPathComponent("home/Library/Keychains")
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        let db = parent.appendingPathComponent("login.keychain-db")
        try Data([1, 2, 3]).write(to: db)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: db.path)
        try body(db.path)
    }

    private func addACL(_ rule: String, to path: String) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/chmod")
        process.arguments = ["+a", rule, path]
        try process.run(); process.waitUntilExit()
        try #require(process.terminationStatus == 0)
    }

    @Test func successfulAddChildCreationDoesNotInvalidateUnchangedKeychainsParent() throws {
        try fixture { path in
            let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
            let lease = try PilotLoginFile(path: path)
            defer { lease.closeFiles() }
            try lease.revalidate() // Pre-add baseline is strict and valid.
            var before = stat(); #expect(lstat(parent.path, &before) == 0)
            try Data([0]).write(to: parent.appendingPathComponent(".fixture-lock"))
            var after = stat(); #expect(lstat(parent.path, &after) == 0)
            #expect(after.st_nlink == before.st_nlink + 1)
            // The new allowance is available ONLY at the successful-add boundary.
            #expect(throws: MacTrustError.unavailable) { try lease.revalidate() }
            #expect(throws: MacTrustError.unavailable) { try lease.revalidate(allowDatabaseReplacement: true) }
            #expect(throws: MacTrustError.unavailable) { try lease.revalidate(afterItemAdd: true) }
            try lease.revalidate(allowDatabaseReplacement: true, afterItemAdd: true)
        }
    }

    @Test(arguments: ["otherAncestor", "twoChildren", "removedChild", "safeModeChange", "unsafeModeChange",
                       "replacedDirectory", "symlinkDirectory", "hardlinkedDB", "symlinkDB", "readOnlyACL", "unsafeACL"])
    func successfulAddStillRejectsUnexpectedFilesystemChanges(_ mutation: String) throws {
        try fixture { path in
            let db = URL(fileURLWithPath: path), parent = db.deletingLastPathComponent()
            let child = parent.appendingPathComponent(".fixture-lock")
            if mutation == "removedChild" { try Data([0]).write(to: child) }
            let lease = try PilotLoginFile(path: path)
            defer { lease.closeFiles() }
            switch mutation {
            case "otherAncestor": try Data([0]).write(to: parent.deletingLastPathComponent().appendingPathComponent(".unexpected"))
            case "twoChildren":
                try Data([0]).write(to: child)
                try Data([0]).write(to: parent.appendingPathComponent(".extra"))
            case "removedChild": try FileManager.default.removeItem(at: child)
            case "safeModeChange": try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: parent.path)
            case "unsafeModeChange": try FileManager.default.setAttributes([.posixPermissions: 0o777], ofItemAtPath: parent.path)
            case "replacedDirectory", "symlinkDirectory":
                let retired = parent.deletingLastPathComponent().appendingPathComponent("retired")
                try FileManager.default.moveItem(at: parent, to: retired)
                if mutation == "symlinkDirectory" {
                    try FileManager.default.createSymbolicLink(at: parent, withDestinationURL: retired)
                } else {
                    try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
                    try Data([1, 2, 3]).write(to: db)
                }
            case "hardlinkedDB": #expect(link(path, parent.appendingPathComponent(".db-alias").path) == 0)
            case "symlinkDB":
                try FileManager.default.moveItem(at: db, to: child)
                try FileManager.default.createSymbolicLink(at: db, withDestinationURL: child)
            case "readOnlyACL": try addACL("everyone allow read", to: parent.path)
            case "unsafeACL": try addACL("everyone allow write", to: parent.path)
            default: Issue.record("Unknown fixture mutation")
            }
            #expect(throws: MacTrustError.unavailable) {
                try lease.revalidate(allowDatabaseReplacement: true, afterItemAdd: true)
            }
        }
    }

    @Test func childAllowanceRequiresExactLoginKeychainsParent() throws {
        try fixture { path in
            let parent = URL(fileURLWithPath: path).deletingLastPathComponent()
            let unrelated = parent.appendingPathComponent("other.db")
            try Data([1]).write(to: unrelated)
            let lease = try PilotLoginFile(path: unrelated.path)
            defer { lease.closeFiles() }
            try Data([0]).write(to: parent.appendingPathComponent(".fixture-lock"))
            #expect(throws: MacTrustError.unavailable) {
                try lease.revalidate(allowDatabaseReplacement: true, afterItemAdd: true)
            }
        }
    }

    @Test func existingAtomicDatabaseReplacementRemainsSupportedWithOneLink() throws {
        try fixture { path in
            let db = URL(fileURLWithPath: path)
            let replacement = db.deletingLastPathComponent().appendingPathComponent(".replacement")
            let lease = try PilotLoginFile(path: path)
            defer { lease.closeFiles() }
            try Data([4, 5, 6]).write(to: replacement)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: replacement.path)
            #expect(rename(replacement.path, path) == 0)
            #expect(throws: MacTrustError.unavailable) { try lease.revalidate() }
            try lease.revalidate(allowDatabaseReplacement: true)
            try lease.revalidate(allowDatabaseReplacement: true, afterItemAdd: true)
        }
    }
}
