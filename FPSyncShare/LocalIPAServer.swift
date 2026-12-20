import Darwin
import Foundation

/// Loopback server in the share extension: serves the shared IPAs once to the
/// main app and then completes the share request.
final class LocalIPAServer {
    private let files: [(name: String, url: URL)]
    private var serverFD: Int32 = -1
    private var finished = false
    var onFinish: (() -> Void)?

    init(files: [(name: String, url: URL)]) {
        self.files = files
    }

    func start() -> UInt16? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var reuse: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                bind(fd, sock, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 1) == 0 else {
            close(fd)
            return nil
        }
        var actual = sockaddr_in()
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                _ = getsockname(fd, sock, &length)
            }
        }
        let port = UInt16(bigEndian: actual.sin_port)
        serverFD = fd
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            self?.acceptLoop()
        }
        return port
    }

    private func acceptLoop() {
        let deadline = ProcessInfo.processInfo.systemUptime + 15
        var clientFD: Int32 = -1
        while ProcessInfo.processInfo.systemUptime < deadline {
            var descriptor = pollfd(fd: serverFD, events: Int16(POLLIN), revents: 0)
            let ready = poll(&descriptor, 1, 200)
            if ready > 0 {
                var clientAddr = sockaddr_in()
                var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
                clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sock in
                        accept(serverFD, sock, &clientLen)
                    }
                }
                if clientFD >= 0 { break }
            }
        }
        defer {
            if clientFD >= 0 { close(clientFD) }
            finish()
        }
        guard clientFD >= 0 else { return }
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = ShareTransfer.send(files: files, to: clientFD)
    }

    private func finish() {
        guard !finished else { return }
        finished = true
        if serverFD >= 0 {
            close(serverFD)
            serverFD = -1
        }
        DispatchQueue.main.async { [weak self] in
            self?.onFinish?()
        }
    }
}
