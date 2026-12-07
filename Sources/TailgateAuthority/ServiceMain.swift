import Foundation
import TailgateLive

/// Embedded application-scoped XPC service. No CLI, public Mach listener, launchd
/// installation, record probe or authority initialization occurs on startup.
@main enum TailgateAuthorityService {
    static func main() {
        let delegate = HelperAuthorityRuntime.listenerDelegate()
        let listener = NSXPCListener.service()
        listener.delegate = delegate
        // Requirements belong on every accepted connection before its resume(),
        // not on the listener; HelperXPCListenerDelegate enforces that contract.
        withExtendedLifetime(delegate) {
            listener.resume()
            RunLoop.current.run()
        }
    }
}
