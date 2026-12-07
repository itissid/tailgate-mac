import CryptoKit
import Foundation
import Security

/// These pins must come from independently verified installation state, not the
/// connecting process or an IPC message. No manifest or Keychain is read here.
public struct HelperXPCPin: Equatable, Sendable {
    public enum Role: String, Sendable {
        case ui = "dev.tailgate.local-review"
        case authority = "dev.tailgate.local-review.authority"
    }
    public let role: Role
    public let certificateSHA256: String
    public let cdhash: String
    public let requirement: String

    public init(role: Role, certificateDER: Data, certificateSHA256: String, cdhash: String) throws {
        guard (1...16_384).contains(certificateDER.count),
              Self.hex(certificateSHA256, count: 64), Self.hex(cdhash, count: 40),
              SHA256.hash(data: certificateDER).map({ String(format: "%02x", $0) }).joined() == certificateSHA256,
              let certificate = SecCertificateCreateWithData(nil, certificateDER as CFData),
              SecCertificateCopyData(certificate) as Data == certificateDER else { throw HelperXPCFailure.untrusted }
        // Security's certificate requirement literal uses SHA1, NOT SHA256. The
        // trusted SHA256 content pin was verified before constructing this term.
        let leaf = Insecure.SHA1.hash(data: certificateDER).map { String(format: "%02x", $0) }.joined()
        let text = "identifier \"\(role.rawValue)\" and certificate leaf = H\"\(leaf)\" and cdhash H\"\(cdhash)\""
        var compiled: SecRequirement?
        guard SecRequirementCreateWithString(text as CFString, [], &compiled) == errSecSuccess,
              compiled != nil else { throw HelperXPCFailure.untrusted }
        self.role = role
        self.certificateSHA256 = certificateSHA256
        self.cdhash = cdhash
        requirement = text
    }

    private static func hex(_ text: String, count: Int) -> Bool {
        text.utf8.count == count && text.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }
}

public struct HelperXPCSnapshot: Equatable, Sendable {
    public let generation: String
    public let ui: HelperXPCPin
    public let authority: HelperXPCPin

    public init(generation: String, ui: HelperXPCPin, authority: HelperXPCPin) throws {
        guard Self.validGeneration(generation), ui.role == .ui, authority.role == .authority else { throw HelperXPCFailure.untrusted }
        self.generation = generation
        self.ui = ui
        self.authority = authority
    }

    static func validGeneration(_ generation: String) -> Bool {
        generation.utf8.count == 20 && generation.utf8.allSatisfy({ (48...57).contains($0) }) && UInt64(generation) != nil
    }
}

/// The production adapter must validate its own installed code AND independently
/// pinned manifest each time it supplies this snapshot. Missing or inconsistent
/// state throws. A default source intentionally cannot open any connection.
public typealias HelperXPCSnapshotSource = @Sendable () throws -> HelperXPCSnapshot
