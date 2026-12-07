import Testing
@testable import TailgateLive

// Pure classification only: no Keychain, app identity, real records, network,
// repair, migration, enrollment, or write-capable test seam is constructed.
struct HelperLegacyTransitionTests {
    private typealias Transition = HelperLegacyTransition

    @Test func allLegacyObservationsKeepMigrationAndReplacementSetupClosed() {
        for legacy in Transition.LegacyObservation.allCases {
            for namespace in Transition.HelperNamespaceObservation.allCases {
                let assessment = Transition.assess(legacy: legacy, helperNamespace: namespace)
                #expect(!assessment.permitsMigratedWrites)
                #expect(!assessment.permitsReplacementSetup)
                #expect(!assessment.message.isEmpty)
            }
        }
    }

    @Test func everyCombinationOfCallerClaimsIsNonAuthoritative() {
        let claims = Transition.CallerClaim.allCases
        for mask in 0..<(1 << claims.count) {
            let selected = Set(claims.enumerated().compactMap { index, claim in
                mask & (1 << index) == 0 ? nil : claim
            })
            for legacy in Transition.LegacyObservation.allCases {
                for namespace in Transition.HelperNamespaceObservation.allCases {
                    let unclaimed = Transition.assess(legacy: legacy, helperNamespace: namespace)
                    let claimed = Transition.assess(legacy: legacy, helperNamespace: namespace, callerClaims: selected)
                    #expect(claimed == unclaimed)
                    #expect(!claimed.permitsMigratedWrites && !claimed.permitsReplacementSetup)
                }
            }
        }
    }

    @Test func resettingOrEmptyingHelperNamespaceCannotHideAnUnresolvedWrite() {
        for namespace in Transition.HelperNamespaceObservation.allCases {
            let assessment = Transition.assess(legacy: .unresolvedWrite, helperNamespace: namespace,
                                              callerClaims: [.freshInstallation, .helperNamespaceReset, .oldAppWasClean])
            #expect(assessment.reason == .unresolvedLegacyWrite)
            #expect(assessment.message.contains("Do not retry or clear protected history"))
        }
    }

    @Test func unreadableIncompleteAndUninspectedRemainDistinctStops() {
        let reasons: [(Transition.LegacyObservation, Transition.Reason)] = [
            (.unavailable, .legacyAccessUnconfirmed),
            (.incompleteOrInconsistent, .legacyIntegrityUnconfirmed),
            (.notInspected, .legacyInspectionRequired)
        ]
        for (observation, expected) in reasons {
            let assessment = Transition.assess(legacy: observation, helperNamespace: .empty,
                                              callerClaims: [.freshInstallation, .installationWasVerified])
            #expect(assessment.reason == expected)
        }
    }

    @Test func missingLegacyRecordsDoNotMintFreshInstallationEvidence() {
        let assessment = Transition.assess(legacy: .absentFromInspectedNamespace,
                                          helperNamespace: .empty,
                                          callerClaims: [.freshInstallation, .helperNamespaceReset, .installationWasVerified])
        #expect(assessment.reason == .freshInstallationNotEstablished)
        #expect(!assessment.permitsReplacementSetup)
        #expect(!assessment.permitsMigratedWrites)
    }

    @Test func cleanLegacyJournalIsNotAnExclusiveHandoffOrCredentialExport() {
        let assessment = Transition.assess(legacy: .journalVerifiedWithoutUnresolvedWrite,
                                          helperNamespace: .empty,
                                          callerClaims: [.oldAppWasClean])
        #expect(assessment.reason == .verifiedHandoffUnavailable)
        #expect(!assessment.permitsMigratedWrites && !assessment.permitsReplacementSetup)
        #expect(assessment.message.contains("no authenticated exclusive handoff"))
    }
}
