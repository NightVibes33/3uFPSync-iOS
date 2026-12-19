import Foundation

/// Cross-thread cancellation flag shared between the UI and the install engine.
/// A tiny object is simpler and safer to pass through escaping contexts than
/// an `@escaping () -> Bool` closure (the closure path crashed in Release).
final class CancelToken {
    private let lock = NSLock()
    private var cancelled = false

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
    }

    var isCancelled: Bool {
        lock.lock()
        defer { lock.unlock() }
        return cancelled
    }
}
