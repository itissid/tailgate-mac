/// Read-only classification of the legacy-to-helper transition. This is not a
/// migration verifier and cannot authorize provisioning or a policy write.
///
/// PilotAuthority verifies its own protected journal, but the current installation
/// pin carries no legacy transaction history or authenticated handoff. In
/// particular, an unreadable/deleted legacy store and an unused helper namespace
/// cannot prove there was no unresolved write. No such proof is invented here.
public enum HelperLegacyTransition {
    /// Local observations supplied by the trusted helper's read-only inspection,
    /// not a decoded client request. Even a fully verified legacy journal proves
    /// only the old authority's state at inspection time, not an exclusive handoff.
    /// This module performs no inspection itself and receives no record contents.
    public enum LegacyObservation: CaseIterable, Sendable {
        case notInspected
        case unavailable
        case incompleteOrInconsistent
        case unresolvedWrite
        case absentFromInspectedNamespace
        case journalVerifiedWithoutUnresolvedWrite
    }

    /// Empty/missing new helper records are never evidence about legacy history.
    public enum HelperNamespaceObservation: CaseIterable, Sendable {
        case notInspected
        case unavailable
        case empty
        case recordsPresent
    }

    /// Untrusted request hints, deliberately separated from local observations.
    /// None can weaken a stop, including a claim to have verified installation.
    /// Never pass client-provided values as LegacyObservation instead.
    public enum CallerClaim: CaseIterable, Hashable, Sendable {
        case freshInstallation
        case helperNamespaceReset
        case oldAppWasClean
        case installationWasVerified
    }

    public enum Reason: String, Sendable {
        case legacyInspectionRequired
        case legacyAccessUnconfirmed
        case legacyIntegrityUnconfirmed
        case unresolvedLegacyWrite
        case freshInstallationNotEstablished
        case verifiedHandoffUnavailable
    }

    public struct Assessment: Equatable, Sendable {
        public let reason: Reason
        fileprivate init(reason: Reason) { self.reason = reason }

        /// Deliberately constant: no migrated-write path exists until a separate,
        /// reviewed handoff verifier and durable cutover protocol are implemented.
        public var permitsMigratedWrites: Bool { false }
        public var permitsReplacementSetup: Bool { false }

        /// Diagnosis is informational only. It is not a capability to read keys,
        /// export records, contact Tailscale, reconcile, repair or clear a lock.
        public var message: String {
            switch reason {
            case .legacyInspectionRequired:
                return "Legacy state has not been inspected. Migration and replacement setup remain blocked."
            case .legacyAccessUnconfirmed:
                return "Legacy state could not be read. Do not treat it as missing or start replacement setup."
            case .legacyIntegrityUnconfirmed:
                return "Legacy state is incomplete or inconsistent. Migration and replacement setup remain blocked."
            case .unresolvedLegacyWrite:
                return "An unresolved legacy write blocks migration and replacement setup. Do not retry or clear protected history."
            case .freshInstallationNotEstablished:
                return "Absence in a namespace does not establish a fresh installation. No authenticated legacy handoff is available."
            case .verifiedHandoffUnavailable:
                return "The legacy journal was verified, but no authenticated exclusive handoff exists. Migration and replacement setup remain blocked."
            }
        }
    }

    /// Classifies existing evidence only. Helper namespace changes and caller
    /// assertions cannot create trust, supersede an unknown write, or authorize
    /// reenrollment. A genuinely fresh verified installation belongs to a separate
    /// installer-controlled admission path; the current code has no issuer for
    /// that evidence, so namespace absence alone is intentionally insufficient.
    public static func assess(
        legacy: LegacyObservation,
        helperNamespace _: HelperNamespaceObservation,
        callerClaims _: Set<CallerClaim> = []
    ) -> Assessment {
        let reason: Reason
        switch legacy {
        case .notInspected: reason = .legacyInspectionRequired
        case .unavailable: reason = .legacyAccessUnconfirmed
        case .incompleteOrInconsistent: reason = .legacyIntegrityUnconfirmed
        case .unresolvedWrite: reason = .unresolvedLegacyWrite
        case .absentFromInspectedNamespace: reason = .freshInstallationNotEstablished
        case .journalVerifiedWithoutUnresolvedWrite: reason = .verifiedHandoffUnavailable
        }
        return Assessment(reason: reason)
    }
}
