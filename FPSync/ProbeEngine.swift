import Darwin
import Foundation
import IDevice

// ATC loopback probe engine.
//
// Scope is deliberately narrow and non-destructive: import a pairing file,
// reach this device's own lockdown/RSD services through a loopback tunnel
// app (LocalDevVPN, StikDebug, or any local loopback scheme; peer
// 10.7.0.1:62078 by default, configurable), ask lockdown to
// start com.apple.atc, connect to the returned port, and report every step.
// It never sends RequestingSync, never talks to any third-party server,
// never writes files on the device, and never installs anything.
//
// The lockdown/RSD plumbing is jkcoxson's idevice FFI (MIT), vendored as
// Vendor/IDevice.xcframework — the same library Drift ships. Pairing-file
// detection mirrors Drift's MinimuxerCommon rules (rppairing keys vs
// lockdown keys). Everything above that layer is written for this probe.

enum PairingKind: String {
    case rppairing = "远程配对"
    case lockdown = "传统配对"
}

enum StepID: String, CaseIterable {
    case pairing, tunnel, lockdown, atcStart, atcConnect, startup
    var title: String {
        switch self {
        case .pairing: return "导入配对文件"
        case .tunnel: return "回环隧道"
        case .lockdown: return "配对校验"
        case .atcStart: return "启动 ATC 服务"
        case .atcConnect: return "连接 ATC 端口"
        case .startup: return "读取启动消息"
        }
    }
    var hint: String {
        switch self {
        case .pairing: return "远程配对或传统配对文件都可以"
        case .tunnel: return "先打开回环隧道（LocalDevVPN、StikDebug 等同类）并连上"
        case .lockdown: return "经隧道问本机 lockdown 要系统版本"
        case .atcStart: return "向 lockdown 请求 com.apple.atc"
        case .atcConnect: return "连上 ATC 返回的端口"
        case .startup: return "等 ATC 的第一条消息"
        }
    }
}

enum StepState: Equatable {
    case pending, running, passed(String), failed(String), skipped(String)
}

struct ProbeEvent {
    let step: StepID
    let state: StepState
}

enum ProbeEngine {
    /// Detect pairing-file kind from plist keys; nil when unrecognized.
    static func detectKind(data: Data) -> PairingKind? {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else { return nil }
        if dict["private_key"] != nil, dict["public_key"] != nil, dict["identifier"] != nil {
            return .rppairing
        }
        let lockdownKeys = ["WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
                            "HostID", "RootCertificate", "UDID", "EscrowBag",
                            "HostCertificate", "DeviceCertificate"]
        if lockdownKeys.allSatisfy({ dict[$0] != nil }) { return .lockdown }
        return nil
    }

    /// Runs the whole probe synchronously on the caller's (background) queue.
    /// `emit` is called for every step transition and log line.
    static func run(pairingData: Data, kind: PairingKind, peerIP: String,
                    lockdownPort: UInt16 = 62078, remotePairingPort: UInt16 = 49152,
                    emit: @escaping (ProbeEvent) -> Void,
                    log: @escaping (String) -> Void) {
        idevice_set_global_timeout(15)
        emit(ProbeEvent(step: .pairing, state: .passed("\(kind.rawValue)文件，\(pairingData.count) 字节")))
        log("pairing kind=\(kind) bytes=\(pairingData.count) peer=\(peerIP) lockdownPort=\(lockdownPort) remotePairingPort=\(remotePairingPort)")

        // Tunnel interface presence is informational: the real proof is the
        // lockdown/RSD conversation below.
        let ifaceUp = interfaceAddresses().contains("10.7.1.1")
        emit(ProbeEvent(step: .tunnel, state: .running))
        log("tunnel iface 10.7.1.1 present=\(ifaceUp)")

        switch kind {
        case .rppairing:
            runRemotePairing(pairingData: pairingData, peerIP: peerIP, remotePairingPort: remotePairingPort, ifaceUp: ifaceUp, emit: emit, log: log)
        case .lockdown:
            runLockdown(pairingData: pairingData, peerIP: peerIP, lockdownPort: lockdownPort, ifaceUp: ifaceUp, emit: emit, log: log)
        }
    }

    // MARK: - Remote pairing (iOS 17+ wireless pairing file, RSD tunnel)

    private static func runRemotePairing(pairingData: Data, peerIP: String, remotePairingPort: UInt16, ifaceUp: Bool,
                                         emit: @escaping (ProbeEvent) -> Void,
                                         log: @escaping (String) -> Void) {
        var pairingFile: OpaquePointer? = nil
        let parseErr = pairingData.withUnsafeBytes { buf in
            rp_pairing_file_from_bytes(buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                       UInt(pairingData.count), &pairingFile)
        }
        if let parseErr {
            fail(.lockdown, "配对文件解析失败", parseErr, emit, log)
            return
        }
        guard let pairingFile else {
            emit(ProbeEvent(step: .lockdown, state: .failed("配对文件句柄为空")))
            return
        }
        defer { rp_pairing_file_free(pairingFile) }

        var adapter: OpaquePointer? = nil
        var handshake: OpaquePointer? = nil
        emit(ProbeEvent(step: .lockdown, state: .running))
        log("tunnel_create_rppairing \(peerIP):\(remotePairingPort)")
        var tunnelErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
        withSockaddr(ip: peerIP, port: remotePairingPort) { ptr, len in
            tunnelErr = "FPSync".withCString { host in
                tunnel_create_rppairing(ptr, len, host, pairingFile, nil, nil, &adapter, &handshake)
            }
        }
        if let tunnelErr {
            emit(ProbeEvent(step: .tunnel, state: .failed(ifaceUp ? "隧道接口在，但配对隧道没建起来" : "没检测到隧道接口 10.7.1.1")))
            fail(.lockdown, "远程配对隧道建立失败", tunnelErr, emit, log)
            return
        }
        guard let adapter, let handshake else {
            emit(ProbeEvent(step: .lockdown, state: .failed("隧道句柄为空")))
            return
        }
        defer {
            rsd_handshake_free(handshake)
            adapter_free(adapter)
        }
        emit(ProbeEvent(step: .tunnel, state: .passed("配对隧道已建立（\(peerIP)）")))
        log("rppairing tunnel established")

        for name in ["com.apple.atc.shim.remote", "com.apple.atc2.shim.remote"] {
            var available = false
            if let err = name.withCString({ rsd_service_available(handshake, $0, &available) }) {
                log("rsd_service_available \(name) error \(describe(err))")
                idevice_error_free(err)
            } else {
                log("RSD service \(name) available=\(available)")
            }
        }

        var client: OpaquePointer? = nil
        if let err = lockdownd_connect_rsd(adapter, handshake, &client) {
            fail(.lockdown, "lockdown（RSD）连接失败", err, emit, log)
            return
        }
        guard let client else {
            emit(ProbeEvent(step: .lockdown, state: .failed("lockdown 句柄为空")))
            return
        }
        defer { lockdownd_client_free(client) }

        if let version = lockdownString(client: client, key: "ProductVersion", log: log) {
            emit(ProbeEvent(step: .lockdown, state: .passed("本机 iOS \(version) 已应答")))
        } else {
            emit(ProbeEvent(step: .lockdown, state: .passed("lockdown 已连接（版本未读到）")))
        }

        emit(ProbeEvent(step: .atcStart, state: .running))
        var port: UInt16 = 0
        var ssl = false
        let startErr = "com.apple.atc".withCString { lockdownd_start_service(client, $0, &port, &ssl) }
        if let startErr {
            log("lockdownd_start_service com.apple.atc failed: \(describe(startErr))")
            idevice_error_free(startErr)
            // Fall back to the RSD-advertised ATC shim port.
            if let shimPort = rsdServicePort(handshake: handshake, name: "com.apple.atc.shim.remote", log: log) {
                port = shimPort
                emit(ProbeEvent(step: .atcStart, state: .passed("StartService 被拒，改用 RSD 公布的 ATC 端口 \(port)")))
            } else {
                emit(ProbeEvent(step: .atcStart, state: .failed("lockdown 拒绝启动 com.apple.atc，RSD 里也没有 ATC 服务")))
                return
            }
        } else {
            emit(ProbeEvent(step: .atcStart, state: .passed("ATC 端口 \(port)，SSL=\(ssl ? "是" : "否")")))
            log("StartService com.apple.atc port=\(port) ssl=\(ssl)")
        }

        emit(ProbeEvent(step: .atcConnect, state: .running))
        var stream: OpaquePointer? = nil
        if let err = adapter_connect(adapter, port, &stream) {
            fail(.atcConnect, "ATC 端口连不上", err, emit, log)
            return
        }
        emit(ProbeEvent(step: .atcConnect, state: .passed("已连上隧道内的 ATC 端口 \(port)")))
        log("adapter_connect port=\(port) ok")
        if let stream { idevice_stream_free(stream) }
        // The vendored FFI exposes no raw read on an adapter stream, so the
        // startup plist cannot be read on this path yet. Say so plainly
        // instead of guessing.
        emit(ProbeEvent(step: .startup, state: .skipped("底层库没暴露原始流读取，这一步还没法读；端口连通已证明 ATC 走回环可达")))
        log("startup message not read: FFI has no raw stream read")
    }

    // MARK: - Traditional lockdown pairing file (TCP provider)

    private static func runLockdown(pairingData: Data, peerIP: String, lockdownPort: UInt16, ifaceUp: Bool,
                                    emit: @escaping (ProbeEvent) -> Void,
                                    log: @escaping (String) -> Void) {
        var pairingFile: OpaquePointer? = nil
        let parseErr = pairingData.withUnsafeBytes { buf in
            idevice_pairing_file_from_bytes(buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                            UInt(pairingData.count), &pairingFile)
        }
        if let parseErr {
            fail(.lockdown, "配对文件解析失败", parseErr, emit, log)
            return
        }
        guard let pairingFile else {
            emit(ProbeEvent(step: .lockdown, state: .failed("配对文件句柄为空")))
            return
        }

        var provider: OpaquePointer? = nil
        var providerErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
        withSockaddr(ip: peerIP, port: lockdownPort) { ptr, _ in
            providerErr = idevice_tcp_provider_new(ptr, pairingFile, "FPSync", &provider)
        }
        if let providerErr {
            idevice_pairing_file_free(pairingFile)
            fail(.lockdown, "TCP provider 创建失败", providerErr, emit, log)
            return
        }
        guard let provider else {
            emit(ProbeEvent(step: .lockdown, state: .failed("provider 句柄为空")))
            return
        }
        // Provider owns the pairing file from here (same as Drift's gateway).
        defer { idevice_provider_free(provider) }

        emit(ProbeEvent(step: .lockdown, state: .running))
        log("lockdownd_connect \(peerIP):\(lockdownPort)")
        var client: OpaquePointer? = nil
        if let err = lockdownd_connect(provider, &client) {
            emit(ProbeEvent(step: .tunnel, state: .failed(ifaceUp ? "隧道接口在，但 lockdown 没应答" : "没检测到隧道接口 10.7.1.1")))
            fail(.lockdown, "lockdown 连接失败", err, emit, log)
            return
        }
        guard let client else {
            emit(ProbeEvent(step: .lockdown, state: .failed("lockdown 句柄为空")))
            return
        }
        defer { lockdownd_client_free(client) }
        emit(ProbeEvent(step: .tunnel, state: .passed("隧道对端 \(peerIP):\(lockdownPort) 已应答")))

        let version = lockdownString(client: client, key: "ProductVersion", log: log)

        // StartSession upgrades lockdown to TLS with the pairing certs;
        // StartService needs that session.
        var sessionPairing: OpaquePointer? = nil
        if let err = idevice_provider_get_pairing_file(provider, &sessionPairing) {
            fail(.lockdown, "取配对文件失败", err, emit, log)
            return
        }
        if let sessionPairing {
            let sessionErr = lockdownd_start_session(client, sessionPairing)
            idevice_pairing_file_free(sessionPairing)
            if let sessionErr {
                fail(.lockdown, "配对校验（StartSession）失败", sessionErr, emit, log)
                return
            }
        }
        log("lockdownd_start_session ok")
        emit(ProbeEvent(step: .lockdown,
                        state: .passed(version.map { "本机 iOS \($0)，配对校验通过" } ?? "配对校验通过")))

        emit(ProbeEvent(step: .atcStart, state: .running))
        var port: UInt16 = 0
        var ssl = false
        if let err = "com.apple.atc".withCString({ lockdownd_start_service(client, $0, &port, &ssl) }) {
            fail(.atcStart, "lockdown 拒绝启动 com.apple.atc", err, emit, log)
            return
        }
        emit(ProbeEvent(step: .atcStart, state: .passed("ATC 端口 \(port)，SSL=\(ssl ? "是" : "否")")))
        log("StartService com.apple.atc port=\(port) ssl=\(ssl)")

        emit(ProbeEvent(step: .atcConnect, state: .running))
        if ssl {
            // TLS to the ATC port with the pairing certificates, via idevice.
            var device: OpaquePointer? = nil
            var connectErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
            withSockaddr(ip: peerIP, port: port) { ptr, len in
                connectErr = idevice_new_tcp_socket(ptr, len, "FPSync", &device)
            }
            if let connectErr {
                fail(.atcConnect, "ATC 端口连不上", connectErr, emit, log)
                return
            }
            guard let device else {
                emit(ProbeEvent(step: .atcConnect, state: .failed("ATC 连接句柄为空")))
                return
            }
            defer { idevice_free(device) }
            var tlsPairing: OpaquePointer? = nil
            if let err = idevice_provider_get_pairing_file(provider, &tlsPairing) {
                fail(.atcConnect, "取配对文件失败", err, emit, log)
                return
            }
            if let tlsPairing {
                let tlsErr = idevice_start_session(device, tlsPairing, false)
                idevice_pairing_file_free(tlsPairing)
                if let tlsErr {
                    fail(.atcConnect, "ATC 的 TLS 握手失败", tlsErr, emit, log)
                    return
                }
            }
            emit(ProbeEvent(step: .atcConnect, state: .passed("已连上 ATC 端口 \(port)，TLS 握手通过")))
            log("ATC TLS session ok port=\(port)")
            emit(ProbeEvent(step: .startup, state: .skipped("ATC 要求 SSL，底层库没暴露原始流读取，这一步还没法读")))
            log("startup message not read: SSL + no raw stream read in FFI")
        } else {
            // Plain ATC: read the first little-endian-length plist.
            switch readStartupMessage(peerIP: peerIP, port: port, log: log) {
            case .connected(let command):
                emit(ProbeEvent(step: .atcConnect, state: .passed("已连上 ATC 端口 \(port)")))
                if let command {
                    emit(ProbeEvent(step: .startup, state: .passed("收到 ATC 消息：\(command)")))
                } else {
                    emit(ProbeEvent(step: .startup, state: .skipped("等了 5 秒，ATC 没发启动消息（连接本身是通的）")))
                }
            case .failed(let reason):
                emit(ProbeEvent(step: .atcConnect, state: .failed(reason)))
            }
        }
    }

    // MARK: - Helpers

    private enum StartupResult {
        case connected(command: String?)
        case failed(String)
    }

    private static func readStartupMessage(peerIP: String, port: UInt16,
                                           log: @escaping (String) -> Void) -> StartupResult {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return .failed("socket 创建失败") }
        defer { close(fd) }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, peerIP, &addr.sin_addr) == 1 else {
            return .failed("对端地址不是 IPv4：\(peerIP)")
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { return .failed("ATC 端口连不上（errno \(errno)）") }
        log("raw TCP connected \(peerIP):\(port)")

        func readExact(_ count: Int) -> Data? {
            var data = Data()
            while data.count < count {
                var buffer = [UInt8](repeating: 0, count: count - data.count)
                let n = recv(fd, &buffer, buffer.count, 0)
                if n <= 0 { return nil }
                data.append(contentsOf: buffer[..<n])
            }
            return data
        }
        guard let header = readExact(4) else {
            log("startup: no header within timeout")
            return .connected(command: nil)
        }
        let length = header.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }.littleEndian
        log("startup header length=\(length)")
        guard length > 0, length < 1_048_576, let body = readExact(Int(length)) else {
            return .connected(command: nil)
        }
        if let plist = try? PropertyListSerialization.propertyList(from: body, options: [], format: nil),
           let dict = plist as? [String: Any] {
            let command = dict["Command"] as? String
            log("startup plist keys=\(dict.keys.sorted()) command=\(command ?? "nil")")
            return .connected(command: command)
        }
        log("startup body is not a plist (\(body.count) bytes)")
        return .connected(command: nil)
    }

    private static func lockdownString(client: OpaquePointer, key: String,
                                       log: @escaping (String) -> Void) -> String? {
        var value: plist_t? = nil
        let err = key.withCString { lockdownd_get_value(client, $0, nil, &value) }
        if let err {
            log("lockdownd_get_value \(key) failed: \(describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let value else { return nil }
        defer { plist_free(value) }
        var stringPtr: UnsafeMutablePointer<CChar>? = nil
        plist_get_string_val(value, &stringPtr)
        guard let stringPtr else { return nil }
        let result = String(cString: stringPtr)
        free(stringPtr)
        log("lockdown \(key)=\(result)")
        return result
    }

    private static func rsdServicePort(handshake: OpaquePointer, name: String,
                                       log: @escaping (String) -> Void) -> UInt16? {
        var info: UnsafeMutablePointer<CRsdService>? = nil
        let err = name.withCString { rsd_get_service_info(handshake, $0, &info) }
        if let err {
            log("rsd_get_service_info \(name) failed: \(describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let info else { return nil }
        defer { rsd_free_service(info) }
        let port = info.pointee.port
        log("RSD \(name) port=\(port) usesRemoteXPC=\(info.pointee.uses_remote_xpc)")
        return port
    }

    private static func describe(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> String {
        let code = err.pointee.code
        if let message = err.pointee.message {
            return "code=\(code) \(String(cString: message))"
        }
        return "code=\(code)"
    }

    private static func fail(_ step: StepID, _ title: String,
                             _ err: UnsafeMutablePointer<IdeviceFfiError>,
                             _ emit: @escaping (ProbeEvent) -> Void,
                             _ log: @escaping (String) -> Void) {
        let detail = describe(err)
        log("\(step.rawValue) FAILED \(title): \(detail)")
        idevice_error_free(err)
        emit(ProbeEvent(step: step, state: .failed("\(title)（\(detail)）")))
    }

    private static func withSockaddr(ip: String, port: UInt16,
                                     _ body: (UnsafePointer<sockaddr>, socklen_t) -> Void) {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        inet_pton(AF_INET, ip, &addr.sin_addr)
        withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    private static func interfaceAddresses() -> Set<String> {
        var result: Set<String> = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>? = nil
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
        defer { freeifaddrs(first) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            if let addr = current.pointee.ifa_addr,
               addr.pointee.sa_family == sa_family_t(AF_INET) {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host,
                               socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                    result.insert(String(cString: host))
                }
            }
            cursor = current.pointee.ifa_next
        }
        return result
    }
}
