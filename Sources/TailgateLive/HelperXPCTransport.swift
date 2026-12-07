import Foundation

/// Foundation invalidates synchronously so an in-flight MainActor operation
/// observes disconnect before its next protected dispatch.
final class HelperXPCConnectionState: @unchecked Sendable {
    private let lock = NSLock()
    private var active = true
    var isActive: Bool { lock.lock(); defer { lock.unlock() }; return active }
    func invalidate() { lock.lock(); active = false; lock.unlock() }
}

/// A handler must call assertCurrent immediately before dispatching any protected
/// operation and again after suspension (in particular after Touch ID/token fetch).
/// This is not a token and is never accepted from a remote process.
@MainActor public struct HelperXPCContext {
    public let sessionID: UUID
    public let generation: String
    private let validate: () throws -> Void
    init(sessionID: UUID, generation: String, validate: @escaping () throws -> Void) {
        self.sessionID = sessionID; self.generation = generation; self.validate = validate
    }
    public func assertCurrent() throws { try validate() }
}

@MainActor public protocol HelperXPCHandling: AnyObject {
    /// Decode and validate the fixed operation-specific payload here. Return only
    /// the documented sanitized reply; never credential/token/record bytes.
    func handle(_ request: HelperXPCRequest, context: HelperXPCContext) async throws -> Data
    /// Invalidate retained reviews/approvals. Must not retry or roll back a write.
    func connectionInvalidated()
}

/// Actual per-connection state engine, also exercised directly by dummy-only tests.
/// NSXPC invokes the wire object on its own queue; all authority runs on MainActor.
@MainActor final class HelperXPCSession {
    let sessionID = UUID()
    let admitted: HelperXPCSnapshot
    private let source: HelperXPCSnapshotSource
    private let factory: @MainActor () throws -> any HelperXPCHandling
    private var handler: (any HelperXPCHandling)?
    private let connectionState: HelperXPCConnectionState
    private var active = true
    private var busy = false
    private var requests = Set<UUID>()

    init(snapshot: HelperXPCSnapshot, source: @escaping HelperXPCSnapshotSource,
         factory: @escaping @MainActor () throws -> any HelperXPCHandling,
         connectionState: HelperXPCConnectionState = HelperXPCConnectionState()) {
        admitted = snapshot; self.source = source; self.factory = factory; self.connectionState = connectionState
    }
    func assertCurrent() throws {
        guard active, connectionState.isActive, !Task.isCancelled else {
            invalidate(); throw HelperXPCFailure.staleGeneration
        }
        do {
            guard try source() == admitted else { throw HelperXPCFailure.staleGeneration }
        } catch {
            invalidate()
            throw HelperXPCFailure.staleGeneration
        }
    }
    func invalidate() {
        guard active else { return }
        active = false
        connectionState.invalidate()
        handler?.connectionInvalidated()
        handler = nil
    }
    func exchange(_ data: Data) async -> Data {
        // Malformed envelopes cannot be replied to with an invented request ID.
        guard let request = try? HelperXPCCodec.request(data) else { invalidate(); return Data() }
        do {
            try assertCurrent()
            guard request.generation == admitted.generation else { throw HelperXPCFailure.staleGeneration }
            guard !busy else { throw HelperXPCFailure.busy }
            guard requests.count < 4096, requests.insert(request.id).inserted else { throw HelperXPCFailure.rejected }
            busy = true
            defer { busy = false }
            if handler == nil { handler = try factory() }
            let context = HelperXPCContext(sessionID: sessionID, generation: admitted.generation) { [weak self] in
                guard let self else { throw HelperXPCFailure.staleGeneration }
                try self.assertCurrent()
            }
            try context.assertCurrent()
            let payload = try await handler!.handle(request, context: context)
            try context.assertCurrent()
            let result = try HelperXPCCodec.encode(HelperXPCReply(request: request, payload: payload))
            if request.operation == .close { invalidate() }
            return result
        } catch {
            let failure = (error as? HelperXPCFailure) ?? .rejected
            if failure == .staleGeneration { invalidate() }
            // Fixed diagnostics only: an arbitrary handler Error is never encoded.
            return (try? HelperXPCCodec.encode(HelperXPCReply(request: request, failure: failure))) ?? Data()
        }
    }
}

/// Only the fixed local-review service. No caller-selected Mach service, process,
/// URL, fallback authority, environment override, or local signing-key operation.
public final class HelperXPCListenerDelegate: NSObject, NSXPCListenerDelegate {
    public static let serviceIdentifier = "dev.tailgate.local-review.authority"
    private let source: HelperXPCSnapshotSource
    private let factory: @MainActor () throws -> any HelperXPCHandling

    public init(source: @escaping HelperXPCSnapshotSource = { throw HelperXPCFailure.untrusted },
                handler: @escaping @MainActor () throws -> any HelperXPCHandling) {
        self.source = source; factory = handler
    }
    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier == getuid(), let snapshot = try? source() else { return false }
        // This rule is generated only from validated fixed-role pins. Compiling it
        // before this call avoids malformed-requirement Objective-C exceptions.
        // DO NOT use a listener-level setter: use every accepted connection.
        connection.setCodeSigningRequirement(snapshot.ui.requirement)
        connection.exportedInterface = NSXPCInterface(with: HelperXPCWire.self)
        // Prepare the MainActor state before resuming. Dispatching synchronous work
        // here could deadlock if the listener's delegate is called on MainActor.
        let exported = HelperXPCLazyExport(snapshot: snapshot, source: source, factory: factory)
        connection.exportedObject = exported
        connection.invalidationHandler = { exported.invalidate() }
        connection.interruptionHandler = { exported.invalidate(); connection.invalidate() }
        connection.resume()
        return true
    }
}

private final class HelperXPCLazyExport: NSObject, HelperXPCWire {
    private let snapshot: HelperXPCSnapshot
    private let source: HelperXPCSnapshotSource
    private let factory: @MainActor () throws -> any HelperXPCHandling
    @MainActor private var session: HelperXPCSession?
    @MainActor private var invalidated = false
    private let connectionState = HelperXPCConnectionState()
    init(snapshot: HelperXPCSnapshot, source: @escaping HelperXPCSnapshotSource,
         factory: @escaping @MainActor () throws -> any HelperXPCHandling) {
        self.snapshot = snapshot; self.source = source; self.factory = factory
    }
    func invalidate() {
        connectionState.invalidate()
        Task { @MainActor in invalidated = true; session?.invalidate(); session = nil }
    }
    func exchange(_ request: Data, withReply reply: @escaping (Data) -> Void) {
        guard request.count <= HelperXPCCodec.maximumRequestBytes else { invalidate(); reply(Data()); return }
        Task { @MainActor in
            guard !invalidated, connectionState.isActive else { reply(Data()); return }
            if session == nil { session = HelperXPCSession(snapshot: snapshot, source: source, factory: factory, connectionState: connectionState) }
            reply(await session!.exchange(request))
        }
    }
}

@MainActor public final class HelperXPCClient {
    private let source: HelperXPCSnapshotSource
    private var connection: NSXPCConnection?
    private var snapshot: HelperXPCSnapshot?
    private var connectionID: UUID?
    private var pending: (id: UUID, continuation: CheckedContinuation<Data, Error>)?
    private var timeout: Task<Void, Never>?

    public init(source: @escaping HelperXPCSnapshotSource = { throw HelperXPCFailure.untrusted }) {
        self.source = source
    }
    deinit { timeout?.cancel(); connection?.invalidate() }

    public func close() {
        let connection = self.connection
        self.connection = nil; snapshot = nil; connectionID = nil
        finish(.failure(HelperXPCFailure.cancelled))
        connection?.invalidate()
    }
    public func send(_ operation: HelperXPCOperation, payload: Data = Data()) async throws -> Data {
        guard pending == nil else { throw HelperXPCFailure.busy }
        guard !Task.isCancelled else { throw HelperXPCFailure.cancelled }
        let current: HelperXPCSnapshot
        do { current = try source() }
        catch { close(); throw HelperXPCFailure.untrusted }
        if let snapshot, current != snapshot { close(); throw HelperXPCFailure.staleGeneration }
        let request = HelperXPCRequest(generation: current.generation, operation: operation, payload: payload)
        let data = try HelperXPCCodec.encode(request)
        if connection == nil {
            let connection = NSXPCConnection(serviceName: HelperXPCListenerDelegate.serviceIdentifier)
            let connectionID = UUID()
            connection.setCodeSigningRequirement(current.authority.requirement)
            connection.remoteObjectInterface = NSXPCInterface(with: HelperXPCWire.self)
            connection.invalidationHandler = { [weak self] in
                Task { @MainActor in self?.disconnected(ifCurrent: connectionID) }
            }
            connection.interruptionHandler = { [weak self] in
                Task { @MainActor in self?.disconnected(ifCurrent: connectionID) }
            }
            snapshot = current; self.connection = connection; self.connectionID = connectionID
            connection.resume()
        }
        guard let connection, let connectionID else { throw HelperXPCFailure.unavailable }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                guard !Task.isCancelled else { continuation.resume(throwing: HelperXPCFailure.cancelled); close(); return }
                pending = (request.id, continuation)
                timeout = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: 150_000_000_000)
                    guard !Task.isCancelled else { return }
                    self?.disconnected(ifCurrent: connectionID)
                }
                guard let remote = connection.remoteObjectProxyWithErrorHandler({ [weak self] _ in
                    Task { @MainActor in self?.disconnected(ifCurrent: connectionID) }
                }) as? HelperXPCWire else { disconnected(ifCurrent: connectionID); return }
                remote.exchange(data) { [weak self] reply in
                    Task { @MainActor in self?.receive(reply, request: request, snapshot: current) }
                }
            }
        } onCancel: { [weak self] in Task { @MainActor in self?.close() } }
    }
    private func receive(_ bytes: Data, request: HelperXPCRequest, snapshot: HelperXPCSnapshot) {
        guard pending?.id == request.id else { return }
        do {
            guard try source() == snapshot, self.snapshot == snapshot else { throw HelperXPCFailure.staleGeneration }
            let reply = try HelperXPCCodec.reply(bytes, to: request)
            if let failure = reply.failure { throw failure }
            finish(.success(reply.payload))
            if request.operation == .close { close() }
        } catch {
            finish(.failure((error as? HelperXPCFailure) ?? .untrusted))
            close()
        }
    }
    private func disconnected(ifCurrent id: UUID) {
        guard id == connectionID else { return }
        let connection = self.connection
        self.connection = nil; snapshot = nil; connectionID = nil
        finish(.failure(HelperXPCFailure.unavailable))
        connection?.invalidate()
    }
    private func finish(_ result: Result<Data, Error>) {
        timeout?.cancel(); timeout = nil
        guard let pending else { return }
        self.pending = nil
        pending.continuation.resume(with: result)
    }
}
