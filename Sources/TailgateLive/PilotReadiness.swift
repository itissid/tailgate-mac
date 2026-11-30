import Foundation

/// Operator/installer diagnostic in the exact installed pilot binary; no input data, network,
/// OAuth records, signing keys, biometric prompts, or policy writer are accessible here.
@MainActor public enum PilotReadiness {
    public static func run() -> String {
        do { try LocalInstall.validate() } catch { return "identity-not-verified" }
        let store: PilotItems
        do { store = try PilotItems() } catch { return "store-unavailable" }
        let slot = "self-check-" + UUID().uuidString.lowercased()
        let a = Data(UUID().uuidString.utf8), b = Data(UUID().uuidString.utf8)
        do { try store.add(slot, a) } catch { return "dummy-add-not-confirmed" }
        var result = "dummy-read-not-confirmed"
        do {
            guard try store.get(slot) == a else { throw MacTrustError.unavailable }
            result = "dummy-unique-add-not-confirmed"
            do { try store.add(slot, b); throw MacTrustError.unavailable } catch MacTrustError.replay { }
            result = "dummy-replace-not-confirmed"
            try store.replace(slot, b)
            guard try store.get(slot) == b else { throw MacTrustError.unavailable }
            result = "ready"
        } catch { /* safe stage only, never OS or item contents */ }
        do {
            try store.delete(slot)
            do { _ = try store.get(slot); return "dummy-cleanup-not-confirmed" }
            catch MacTrustError.missing { return result }
        } catch { return "dummy-cleanup-not-confirmed" }
    }
}
