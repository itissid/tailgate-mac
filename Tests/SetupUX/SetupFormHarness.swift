// Real LiveModel state transitions, synthetic callbacks only. Do not activate
// a trusted session or construct any View: no Keychain, app or network access.
import Foundation
import TailgateLive

private enum SyntheticFailure: Error, CustomStringConvertible {
    case rejected
    var description: String { "synthetic-private-error-description" }
}
private enum CheckFailure: Error { case invariant }

@main @MainActor private struct SetupFormHarness {
    typealias Field = LiveModel.CredentialField

    static func require(_ condition: @autoclosure () -> Bool) throws {
        guard condition() else { throw CheckFailure.invariant }
    }

    static func fixture() -> LiveModel {
        let model = LiveModel()
        model.tailnet = "example.test"
        model.vm = "fixture-vm"
        model.source = "tag:fixture-source"
        model.readClientID = "synthetic reader identifier"
        model.readSecret = "synthetic reader material"
        model.writeClientID = "synthetic writer identifier"
        model.writeSecret = "synthetic writer material"
        // No activate(): these values test UI state, not provisioning validity.
        return model
    }

    static func values(_ model: LiveModel) -> [String] {
        [model.tailnet, model.vm, model.source, model.readClientID,
         model.readSecret, model.writeClientID, model.writeSecret]
    }

    static func privateValues(_ model: LiveModel) -> [String] { Array(values(model).dropFirst(3)) }

    static func run(_ scenario: String) throws {
        switch scenario {
        case "initial":
            let model = LiveModel()
            try require(Field.allCases.count == 4)
            try require(values(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil)
            try require(!model.active && !model.busy && !model.isConfigured)
        case "reveal-hide":
            let model = fixture()
            let original = values(model)
            for field in Field.allCases {
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == field)
                try require(values(model) == original)
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == nil)
                try require(values(model) == original)
            }
        case "switch-reveal":
            let model = fixture()
            let original = values(model)
            for field in Field.allCases {
                model.toggleCredentialVisibility(field)
                try require(model.revealedCredential == field)
                try require(values(model) == original)
            }
            model.remaskCredentials()
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
        case "edit-while-revealed":
            let model = fixture()
            model.toggleCredentialVisibility(.readSecret)
            model.readSecret = "edited synthetic text"
            model.toggleCredentialVisibility(.readSecret)
            try require(model.readSecret == "edited synthetic text")
            try require(model.revealedCredential == nil)
        case "failure-retry-success":
            let model = fixture()
            let original = values(model)
            try require(original.count == 7 && model.completeSetup)
            var attempts = 0
            for _ in 0..<2 {
                model.toggleCredentialVisibility(.writeSecret)
                var stateAtSave = false
                model.saveConfiguration(using: {
                    attempts += 1
                    stateAtSave = model.revealedCredential == nil && model.busy
                    throw SyntheticFailure.rejected
                })
                try require(stateAtSave)
                try require(values(model) == original)
                try require(model.revealedCredential == nil)
                try require(!model.busy && !model.isConfigured && model.setupExpanded)
                try require(!model.status.contains(SyntheticFailure.rejected.description))
                try require(model.status.contains("remain in this open form"))
            }
            model.writeSecret = "corrected synthetic writer text"
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 3)
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(Array(values(model).prefix(3)) == Array(original.prefix(3)))
            try require(model.revealedCredential == nil)
            try require(model.isConfigured && !model.busy && !model.setupExpanded)
        case "typed-failure":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration(using: { throw LiveFailure.settings })
            try require(values(model) == original)
            try require(model.revealedCredential == nil && !model.busy)
            try require(model.status.contains(LiveFailure.settings.rawValue))
            try require(model.status.contains("remain in this open form"))
        case "success-clears":
            let model = fixture()
            model.toggleCredentialVisibility(.writeSecret)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 1)
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil)
            try require(model.isConfigured && !model.setupExpanded && !model.busy)
        case "close-clears":
            let model = fixture()
            model.saveConfiguration(using: { throw SyntheticFailure.rejected })
            model.toggleCredentialVisibility(.readSecret)
            model.close()
            try require(privateValues(model).allSatisfy(\.isEmpty))
            try require(model.revealedCredential == nil && !model.active && !model.isConfigured)
            model.close() // Repeated close must be harmless.
            try require(privateValues(model).allSatisfy(\.isEmpty))
            let reopened = LiveModel()
            try require(values(reopened).allSatisfy(\.isEmpty))
            try require(reopened.revealedCredential == nil)
        case "collapse-remasks":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.setupExpanded = false
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
            model.setupExpanded = true
            try require(model.revealedCredential == nil)
        case "incomplete-guard":
            let model = fixture()
            model.writeSecret = ""
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 0 && !model.busy && !model.isConfigured)
            try require(model.revealedCredential == nil)
            try require(values(model) == original)
        case "busy-guard":
            let model = fixture()
            let original = values(model)
            model.busy = true
            model.toggleCredentialVisibility(.readSecret)
            try require(model.revealedCredential == nil)
            var attempts = 0
            model.saveConfiguration(using: { attempts += 1 })
            try require(attempts == 0 && model.busy)
            try require(values(model) == original)
        case "inactive-save":
            let model = fixture()
            let original = values(model)
            model.toggleCredentialVisibility(.readSecret)
            model.saveConfiguration() // No controller; must not touch authority.
            try require(values(model) == original)
            try require(model.revealedCredential == nil)
            try require(!model.active && !model.isConfigured && !model.busy)
        default:
            throw CheckFailure.invariant
        }
    }

    static func main() {
        guard CommandLine.arguments.count == 2 else { exit(2) }
        do {
            try run(CommandLine.arguments[1])
            print("PASS")
        } catch {
            // Only a fixed verdict escapes; never render an error or field value.
            print("FAIL")
            exit(1)
        }
    }
}
