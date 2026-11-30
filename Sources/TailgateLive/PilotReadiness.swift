import Foundation

/// Operator/installer diagnostic in the exact installed pilot binary; no input data, network,
/// OAuth records, signing keys, biometric prompts, or policy writer are accessible here.
@MainActor public enum PilotReadiness {
    public static func run() -> String {
        do { try LocalInstall.validate() } catch { return "identity-not-verified" }
        let store: PilotItems
        do { store = try PilotItems() } catch { return "store-unavailable" }
        return run(store: store, diagnostic: { store.diagnostic })
    }

    /// Admin-only diagnostic for an already-known scratch account. No discovery,
    /// new item, secret read, cleanup, or readiness claim. Keep off agent IPC paths.
    public static func inspectScratch(slot: String) -> String {
        do { try PilotStoreRules.validateScratch(slot: slot) } catch { return "scratch-input-not-accepted" }
        do { try LocalInstall.validate() } catch { return "identity-not-verified" }
        let store: PilotItems
        do { store = try PilotItems() } catch { return "store-unavailable" }
        return inspectScratch(slot: slot, inspect: { try store.inspectScratch($0) }, diagnostic: { store.diagnostic })
    }

    // Fake-only seam: the production closure invokes the metadata-only method,
    // never PilotAuthorityStorage.get or the write-capable readiness round trip.
    static func inspectScratch(slot: String, inspect: (String) throws -> Void,
                               diagnostic: () -> PilotStoreDiagnostic) -> String {
        do { try PilotStoreRules.validateScratch(slot: slot) } catch { return "scratch-input-not-accepted" }
        do { try inspect(slot); return "scratch-acl-verified" }
        catch { return "scratch-acl-not-confirmed:" + diagnostic().suffix }
    }

    private enum CheckFailure: Error { case mismatch }

    // Internal fake-only test seam. The public entry point still validates the
    // installed identity before constructing or touching a store.
    static func run(store: PilotAuthorityStorage, diagnostic: () -> PilotStoreDiagnostic) -> String {
        let slot = "self-check-" + UUID().uuidString.lowercased()
        let a = Data(UUID().uuidString.utf8), b = Data(UUID().uuidString.utf8)
        func failure(_ stage: String) -> String { stage + ":" + diagnostic().suffix }
        do { try store.add(slot, a) } catch {
            // Add may have persisted before an ACL/invariant failure. Never
            // bypass validation or attempt rollback deletion on that path.
            return failure("dummy-add-not-confirmed")
        }
        var result = "dummy-read-not-confirmed"
        do {
            guard try store.get(slot) == a else { throw CheckFailure.mismatch }
            result = "dummy-unique-add-not-confirmed"
            do { try store.add(slot, b); throw CheckFailure.mismatch } catch MacTrustError.replay { }
            result = "dummy-replace-not-confirmed"
            try store.replace(slot, b)
            guard try store.get(slot) == b else { throw CheckFailure.mismatch }
            result = "ready"
        } catch is CheckFailure { /* No store error: retain only the check stage. */ }
        catch { result = failure(result) } // Capture before cleanup changes the diagnostic.
        do {
            try store.delete(slot)
            do { _ = try store.get(slot); return "dummy-cleanup-not-confirmed" }
            catch MacTrustError.missing { return result }
        } catch { return failure("dummy-cleanup-not-confirmed") }
    }
}
