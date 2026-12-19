import Darwin
import Foundation
import IDevice

// ATC probe engine (5 steps, read-only).
//
// 1. 配对与隧道  — pairing file → remote-pairing tunnel + RSD handshake
//                 (or legacy lockdown provider + StartSession).
// 2. 设备信息     — UDID, iOS version, FairPlay certificate/type/key type
//                 from lockdown (`com.apple.mobile.iTunes`).
// 3. 3u step2    — POST the step-2 pack with the UDID to 3u, keep Grappa.
//                 Probe only: never posts step 3, never writes auth files.
// 4. ATC 原始流  — go straight to RSD `com.apple.atc.shim.remote` (no
//                 lockdownd_start_service noise), read the startup plists,
//                 send RequestingSync, wait for ReadyForSync over the raw
//                 framed stream (`adapter_send` / `adapter_recv`).
// 5. AFC 只读    — list `/AirFair/sync` and stat afsync.rq / .sig. Never writes.
//
// The legacy (traditional lockdown pairing) path does the same where the
// transport allows it; SSL ATC on that path is skipped because this FFI has no
// raw read for TLS streams.

enum StepID: String, CaseIterable {
    case tunnel, device, server, atc, afc

    var title: String {
        switch self {
        case .tunnel: return "配对与隧道"
        case .device: return "设备信息"
        case .server: return "3u step2（Grappa）"
        case .atc: return "ATC 原始流"
        case .afc: return "AFC 只读检查"
        }
    }

    var hint: String {
        switch self {
        case .tunnel: return "建立远程配对隧道并完成 RSD 握手（或传统配对的 lockdown 校验）"
        case .device: return "读 UDID、系统版本、FairPlay 证书与设备类型"
        case .server: return "向 3u 验证 step2 拿 Grappa，不写授权"
        case .atc: return "直连 RSD atc.shim.remote，读启动消息并发 RequestingSync"
        case .afc: return "只读列出 /AirFair/sync 里的 afsync.rq 与 .sig"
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

struct DeviceReadout {
    var udid: String? = nil
    var productVersion: String? = nil
    var productType: String? = nil
    var buildVersion: String? = nil
    var fairPlayCertificate: Data? = nil
    var fairPlayDeviceType: UInt64? = nil
    var keyTypeSupportVersion: UInt64? = nil
}

enum ProbeEngine {
    /// Detect pairing-file kind from plist keys; nil when unrecognized.
    static func detectKind(data: Data) -> PairingKind? {
        PairingRecord.detectKind(data: data)
    }

    /// True when `ip` is a dotted-quad IPv4 literal.
    static func isValidIPv4(_ ip: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, ip, &addr) == 1
    }

    /// Runs the whole probe synchronously on the caller's (background) queue.
    /// `emit` is called for every step transition and log line.
    static func run(pairingData: Data, kind: PairingKind, peerIP: String,
                    lockdownPort: UInt16 = 62078, remotePairingPort: UInt16 = 49152,
                    shouldCancel: @escaping () -> Bool = { false },
                    emit: @escaping (ProbeEvent) -> Void,
                    log: @escaping (String) -> Void) {
        idevice_set_global_timeout(15)
        log("pairing kind=\(kind.rawValue) bytes=\(pairingData.count) peer=\(peerIP) "
            + "lockdownPort=\(lockdownPort) remotePairingPort=\(remotePairingPort)")
        log("tunnel IPv4 addresses=\(interfaceAddresses().sorted())")
        emit(ProbeEvent(step: .tunnel, state: .running))

        guard isValidIPv4(peerIP) else {
            log("invalid IPv4 peer: \(peerIP)")
            emit(ProbeEvent(step: .tunnel, state: .failed("对端地址不是 IPv4：\(peerIP)")))
            return
        }

        switch kind {
        case .rppairing:
            runRemotePairing(pairingData: pairingData, peerIP: peerIP,
                             remotePairingPort: remotePairingPort,
                             shouldCancel: shouldCancel, emit: emit, log: log)
        case .lockdown:
            runLockdown(pairingData: pairingData, peerIP: peerIP, lockdownPort: lockdownPort,
                        shouldCancel: shouldCancel, emit: emit, log: log)
        }
    }

    // MARK: - Remote pairing (RPPairing file → RSD tunnel)

    private static func runRemotePairing(pairingData: Data, peerIP: String, remotePairingPort: UInt16,
                                         shouldCancel: @escaping () -> Bool,
                                         emit: @escaping (ProbeEvent) -> Void,
                                         log: @escaping (String) -> Void) {
        var pairingFile: OpaquePointer? = nil
        let parseErr = pairingData.withUnsafeBytes { buf in
            rp_pairing_file_from_bytes(buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                       UInt(pairingData.count), &pairingFile)
        }
        if let parseErr {
            failMessage(.tunnel, "配对文件解析失败", parseErr, emit, log)
            return
        }
        guard let pairingFile else {
            emit(ProbeEvent(step: .tunnel, state: .failed("配对文件句柄为空")))
            return
        }
        defer { rp_pairing_file_free(pairingFile) }

        var adapter: OpaquePointer? = nil
        var handshake: OpaquePointer? = nil
        log("tunnel_create_rppairing \(peerIP):\(remotePairingPort)")
        var tunnelErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
        withSockaddr(ip: peerIP, port: remotePairingPort) { ptr, len in
            tunnelErr = "FPSync".withCString { host in
                tunnel_create_rppairing(ptr, len, host, pairingFile, nil, nil, &adapter, &handshake)
            }
        }
        if let tunnelErr {
            let detail = describe(tunnelErr)
            idevice_error_free(tunnelErr)
            log("tunnel_create_rppairing failed: \(detail)")
            emit(ProbeEvent(step: .tunnel, state: .failed("配对隧道建立失败（\(detail)）")))
            return
        }
        guard let adapter, let handshake else {
            emit(ProbeEvent(step: .tunnel, state: .failed("隧道句柄为空")))
            return
        }
        defer {
            rsd_handshake_free(handshake)
            adapter_free(adapter)
        }
        emit(ProbeEvent(step: .tunnel, state: .passed("配对隧道与 RSD 握手已建立（\(peerIP)）")))
        log("rppairing tunnel + RSD handshake established")
        logRSDIdentity(handshake: handshake, log: log)

        if cancelRemaining(from: .device, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 2. Device info through lockdown over RSD.
        emit(ProbeEvent(step: .device, state: .running))
        let readout = readDeviceInfoRSD(adapter: adapter, handshake: handshake,
                                        emit: emit, log: log)
        if cancelRemaining(from: .server, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 3. 3u step 2 (Grappa only).
        let grappa = runStep2(udid: readout.udid, emit: emit, log: log)
        if cancelRemaining(from: .atc, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 4. ATC raw stream straight from RSD atc.shim.remote.
        let atcStream = runAtcRSD(adapter: adapter, handshake: handshake, grappa: grappa,
                                  shouldCancel: shouldCancel, emit: emit, log: log)
        defer { if let atcStream { idevice_stream_free(atcStream) } }
        if cancelRemaining(from: .afc, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 5. AFC read-only look at /AirFair/sync while the ATC session is open.
        emit(ProbeEvent(step: .afc, state: .running))
        var afc: OpaquePointer? = nil
        if let err = afc_client_connect_rsd(adapter, handshake, &afc) {
            failMessage(.afc, "AFC（RSD）连接失败", err, emit, log)
            return
        }
        guard let afc else {
            emit(ProbeEvent(step: .afc, state: .failed("AFC 句柄为空")))
            return
        }
        defer { afc_client_free(afc) }
        inspectAFC(client: afc, atcReady: grappa != nil, emit: emit, log: log)
    }

    // MARK: - Traditional lockdown pairing file (TCP provider)

    private static func runLockdown(pairingData: Data, peerIP: String, lockdownPort: UInt16,
                                    shouldCancel: @escaping () -> Bool,
                                    emit: @escaping (ProbeEvent) -> Void,
                                    log: @escaping (String) -> Void) {
        var pairingFile: OpaquePointer? = nil
        let parseErr = pairingData.withUnsafeBytes { buf in
            idevice_pairing_file_from_bytes(buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                                            UInt(pairingData.count), &pairingFile)
        }
        if let parseErr {
            failMessage(.tunnel, "配对文件解析失败", parseErr, emit, log)
            return
        }
        guard let pairingFile else {
            emit(ProbeEvent(step: .tunnel, state: .failed("配对文件句柄为空")))
            return
        }

        var provider: OpaquePointer? = nil
        var providerErr: UnsafeMutablePointer<IdeviceFfiError>? = nil
        withSockaddr(ip: peerIP, port: lockdownPort) { ptr, _ in
            providerErr = idevice_tcp_provider_new(ptr, pairingFile, "FPSync", &provider)
        }
        if let providerErr {
            idevice_pairing_file_free(pairingFile)
            failMessage(.tunnel, "TCP provider 创建失败", providerErr, emit, log)
            return
        }
        guard let provider else {
            emit(ProbeEvent(step: .tunnel, state: .failed("provider 句柄为空")))
            return
        }
        // Provider owns the pairing file from here (same as Drift's gateway).
        defer { idevice_provider_free(provider) }

        log("lockdownd_connect \(peerIP):\(lockdownPort)")
        var client: OpaquePointer? = nil
        if let err = lockdownd_connect(provider, &client) {
            let detail = describe(err)
            idevice_error_free(err)
            log("lockdown connect failed: \(detail)")
            emit(ProbeEvent(step: .tunnel, state: .failed("lockdown 连接失败（\(detail)）")))
            return
        }
        guard let client else {
            emit(ProbeEvent(step: .tunnel, state: .failed("lockdown 句柄为空")))
            return
        }
        defer { lockdownd_client_free(client) }

        var sessionPairing: OpaquePointer? = nil
        if let err = idevice_provider_get_pairing_file(provider, &sessionPairing) {
            failMessage(.tunnel, "取配对文件失败", err, emit, log)
            return
        }
        if let sessionPairing {
            let sessionErr = lockdownd_start_session(client, sessionPairing)
            idevice_pairing_file_free(sessionPairing)
            if let sessionErr {
                failMessage(.tunnel, "配对校验（StartSession）失败", sessionErr, emit, log)
                return
            }
        }
        log("lockdownd_start_session ok")
        let version = lockdownString(client: client, key: "ProductVersion", domain: nil, log: log)
        emit(ProbeEvent(step: .tunnel,
                        state: .passed(version.map { "隧道对端已应答，配对校验通过（iOS \($0)）" }
                                        ?? "隧道对端已应答，配对校验通过")))

        if cancelRemaining(from: .device, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 2. Device info.
        emit(ProbeEvent(step: .device, state: .running))
        let readout = readDeviceInfo(client: client, log: log, productVersion: version)
        emitDeviceStep(readout, emit: emit, log: log)
        if cancelRemaining(from: .server, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 3. 3u step 2 (Grappa only).
        let grappa = runStep2(udid: readout.udid, emit: emit, log: log)
        if cancelRemaining(from: .atc, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 4. ATC raw stream: legacy path is only readable when the service is plain TCP.
        var atcSocket: Int32? = nil
        defer { if let atcSocket { close(atcSocket) } }
        var atcReady = false
        emit(ProbeEvent(step: .atc, state: .running))
        var port: UInt16 = 0
        var ssl = false
        if let err = "com.apple.atc".withCString({ lockdownd_start_service(client, $0, &port, &ssl) }) {
            failMessage(.atc, "lockdown 拒绝启动 com.apple.atc", err, emit, log)
        } else if ssl {
            log("atc: com.apple.atc requires SSL on legacy path; raw stream read unavailable")
            emit(ProbeEvent(step: .atc,
                            state: .skipped("传统配对的 com.apple.atc 要求 SSL，探针只在 RSD atc.shim.remote 上读原始流；请用 iOS 27 无线配对或远程配对文件")))
        } else if let grappa {
            let fd = openATCSocket(peerIP: peerIP, port: port, log: log)
            if let fd {
                atcSocket = fd
                let connection = AtcConnection(socket: fd, log: log)
                switch AtcHandshake.run(connection: connection, grappa: grappa,
                                        shouldCancel: shouldCancel, log: log) {
                case .success(let outcome):
                    atcReady = true
                    let g = outcome.readyGrappa.map { "\($0.count) 字节" } ?? "未返回"
                    emit(ProbeEvent(step: .atc,
                                    state: .passed("已读启动消息，RequestingSync → ReadyForSync，DeviceInfo.Grappa \(g)")))
                case .failure(let failure):
                    log("atc FAILED: \(failure.message)")
                    emit(ProbeEvent(step: .atc, state: .failed(failure.message)))
                }
            } else {
                emit(ProbeEvent(step: .atc, state: .failed("ATC 端口连不上")))
            }
        } else {
            emit(ProbeEvent(step: .atc, state: .skipped("没有 step2 Grappa，跳过 RequestingSync")))
        }

        if cancelRemaining(from: .afc, shouldCancel: shouldCancel, emit: emit, log: log) { return }

        // 5. AFC read-only via the lockdown provider.
        emit(ProbeEvent(step: .afc, state: .running))
        var afc: OpaquePointer? = nil
        if let err = afc_client_connect(provider, &afc) {
            failMessage(.afc, "AFC 连接失败", err, emit, log)
            return
        }
        guard let afc else {
            emit(ProbeEvent(step: .afc, state: .failed("AFC 句柄为空")))
            return
        }
        defer { afc_client_free(afc) }
        inspectAFC(client: afc, atcReady: atcReady, emit: emit, log: log)
    }

    // MARK: - Step 2: device info

    private static func readDeviceInfoRSD(adapter: OpaquePointer, handshake: OpaquePointer,
                                          emit: @escaping (ProbeEvent) -> Void,
                                          log: @escaping (String) -> Void) -> DeviceReadout {
        var client: OpaquePointer? = nil
        if let err = lockdownd_connect_rsd(adapter, handshake, &client) {
            failMessage(.device, "lockdown（RSD）连接失败", err, emit, log)
            return DeviceReadout()
        }
        guard let client else {
            emit(ProbeEvent(step: .device, state: .failed("lockdown 句柄为空")))
            return DeviceReadout()
        }
        defer { lockdownd_client_free(client) }
        let version = lockdownString(client: client, key: "ProductVersion", domain: nil, log: log)
        let readout = readDeviceInfo(client: client, log: log, productVersion: version)
        emitDeviceStep(readout, emit: emit, log: log)
        return readout
    }

    private static func readDeviceInfo(client: OpaquePointer, log: @escaping (String) -> Void,
                                       productVersion: String?) -> DeviceReadout {
        var out = DeviceReadout()
        out.productVersion = productVersion
        out.udid = lockdownString(client: client, key: "UniqueDeviceID", domain: nil, log: log)
        out.productType = lockdownString(client: client, key: "ProductType", domain: nil, log: log)
        out.buildVersion = lockdownString(client: client, key: "BuildVersion", domain: nil, log: log)

        let domain = "com.apple.mobile.iTunes"
        out.fairPlayCertificate = lockdownData(client: client, key: "FairPlayCertificate",
                                               domain: domain, log: log)
        out.fairPlayDeviceType = lockdownUInt(client: client, key: "FairPlayDeviceType",
                                              domain: domain, log: log)
        out.keyTypeSupportVersion = lockdownUInt(client: client, key: "KeyTypeSupportVersion",
                                                 domain: domain, log: log)
        return out
    }

    private static func emitDeviceStep(_ readout: DeviceReadout,
                                       emit: @escaping (ProbeEvent) -> Void,
                                       log: @escaping (String) -> Void) {
        let cert = readout.fairPlayCertificate.map { "\($0.count) 字节" } ?? "未读到"
        let fpType = readout.fairPlayDeviceType.map { "\($0)" } ?? "未读到"
        let keyType = readout.keyTypeSupportVersion.map { "\($0)" } ?? "未读到"
        log("device UDID=\(readout.udid ?? "nil") ProductVersion=\(readout.productVersion ?? "nil") "
            + "ProductType=\(readout.productType ?? "nil") BuildVersion=\(readout.buildVersion ?? "nil") "
            + "FairPlayCertificate=\(cert) FairPlayDeviceType=\(fpType) KeyTypeSupportVersion=\(keyType)")
        if let udid = readout.udid {
            emit(ProbeEvent(step: .device,
                            state: .passed("iOS \(readout.productVersion ?? "?")（\(readout.productType ?? "?")），"
                                + "UDID \(udid)，FairPlay 证书 \(cert)，"
                                + "FairPlay 设备类型 \(fpType)，KeyType \(keyType)")))
        } else {
            emit(ProbeEvent(step: .device,
                            state: .failed("lockdown 没返回 UDID（版本 \(readout.productVersion ?? "?")，"
                                + "FairPlay 证书 \(cert)）")))
        }
    }

    // MARK: - Step 3: 3u step 2

    private static func runStep2(udid: String?, emit: @escaping (ProbeEvent) -> Void,
                                 log: @escaping (String) -> Void) -> Data? {
        guard let udid else {
            log("server skipped: no UDID")
            emit(ProbeEvent(step: .server, state: .failed("没有 UDID，无法请求 3u step2")))
            return nil
        }
        emit(ProbeEvent(step: .server, state: .running))
        do {
            let result = try ThreeUClient.step2(udid: udid, log: log)
            let detail = String(format: "step2 通过：Grappa %d 字节，value=0x%08x（只验证，未写授权）",
                                result.grappa.count, result.value)
            emit(ProbeEvent(step: .server, state: .passed(detail)))
            return result.grappa
        } catch {
            log("3u step2 FAILED: \(error.localizedDescription)")
            emit(ProbeEvent(step: .server, state: .failed("3u step2 失败：\(error.localizedDescription)")))
            return nil
        }
    }

    // MARK: - Step 4: ATC raw stream

    private static func runAtcRSD(adapter: OpaquePointer, handshake: OpaquePointer, grappa: Data?,
                                  shouldCancel: @escaping () -> Bool,
                                  emit: @escaping (ProbeEvent) -> Void,
                                  log: @escaping (String) -> Void) -> OpaquePointer? {
        guard let grappa else {
            log("atc skipped: no step2 Grappa")
            emit(ProbeEvent(step: .atc, state: .skipped("没有 step2 Grappa，跳过 RequestingSync")))
            return nil
        }
        emit(ProbeEvent(step: .atc, state: .running))

        // Straight to the RSD-advertised shim; never call lockdownd_start_service
        // on this path (it fails and only adds noise).
        guard let port = rsdServicePort(handshake: handshake,
                                        name: "com.apple.atc.shim.remote", log: log) else {
            emit(ProbeEvent(step: .atc, state: .failed("RSD 没公布 com.apple.atc.shim.remote")))
            return nil
        }
        log("RSD com.apple.atc.shim.remote port=\(port)")

        var stream: OpaquePointer? = nil
        if let err = adapter_connect(adapter, port, &stream) {
            failMessage(.atc, "连接 atc.shim.remote 端口失败", err, emit, log)
            return nil
        }
        guard let stream else {
            emit(ProbeEvent(step: .atc, state: .failed("ATC 流句柄为空")))
            return nil
        }

        let connection = AtcConnection(adapterStream: stream, log: log)
        switch AtcHandshake.run(connection: connection, grappa: grappa,
                                shouldCancel: shouldCancel, log: log) {
        case .success(let outcome):
            let g = outcome.readyGrappa.map { "\($0.count) 字节" } ?? "未返回"
            emit(ProbeEvent(step: .atc,
                            state: .passed("已读启动消息，RequestingSync → ReadyForSync，DeviceInfo.Grappa \(g)")))
        case .failure(let failure):
            log("atc FAILED: \(failure.message)")
            emit(ProbeEvent(step: .atc, state: .failed(failure.message)))
        }
        // Keep the stream open: the device only keeps /AirFair/sync populated
        // while the ATC session is alive.
        return stream
    }

    private static func openATCSocket(peerIP: String, port: UInt16,
                                      log: @escaping (String) -> Void) -> Int32? {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            log("atc socket 创建失败")
            return nil
        }
        var timeout = timeval(tv_sec: 5, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, peerIP, &addr.sin_addr) == 1 else {
            log("对端地址不是 IPv4：\(peerIP)")
            close(fd)
            return nil
        }
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            log("ATC 端口连不上（errno \(errno)）")
            close(fd)
            return nil
        }
        log("raw TCP connected \(peerIP):\(port)")
        return fd
    }

    // MARK: - Step 5: AFC read-only

    private static func inspectAFC(client: OpaquePointer, atcReady: Bool,
                                   emit: @escaping (ProbeEvent) -> Void,
                                   log: @escaping (String) -> Void) {
        let directory = "/AirFair/sync"

        var entries: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>? = nil
        var count = 0
        var listError: String? = nil
        let listErr = directory.withCString { afc_list_directory(client, $0, &entries, &count) }
        if let listErr {
            listError = describe(listErr)
            idevice_error_free(listErr)
            log("afc_list_directory \(directory) failed: \(listError ?? "")")
        }
        var names: [String] = []
        // The vendored FFI exposes afc_list_directory but no matching free
        // function, so this array is intentionally left for the probe process
        // to reclaim (a few hundred bytes per manual run).
        if let entries {
            for index in 0..<count {
                if let ptr = entries[index] { names.append(String(cString: ptr)) }
            }
        }
        log("afc_list_directory \(directory) count=\(count) entries=\(names.sorted())")

        var sizes: [String: Int] = [:]
        var infoErrors: [String] = []
        for name in ["afsync.rq", "afsync.rq.sig"] {
            let path = directory + "/" + name
            var info = AfcFileInfo()
            let err = path.withCString { afc_get_file_info(client, $0, &info) }
            if let err {
                let detail = describe(err)
                idevice_error_free(err)
                infoErrors.append("\(name): \(detail)")
                log("afc_get_file_info \(path) failed: \(detail)")
            } else {
                sizes[name] = info.size
                log("afc_get_file_info \(path) size=\(info.size) modified=\(info.modified)")
                afc_file_info_free(&info)
            }
        }

        let sizeText = ["afsync.rq", "afsync.rq.sig"].map { name in
            if let size = sizes[name] { return "\(name)=\(size) 字节" }
            return "\(name)=无"
        }.joined(separator: "，")

        if sizes.isEmpty && listError != nil {
            let detail = "AFC 已连上，但 /AirFair/sync 读不到：\(listError ?? "无")"
                + (infoErrors.isEmpty ? "" : "（\(infoErrors.joined(separator: "；"))）")
            let state: StepState = atcReady ? .failed(detail) : .skipped(detail)
            emit(ProbeEvent(step: .afc, state: state))
            return
        }
        let entriesText = names.isEmpty
            ? "目录为空"
            : "条目 \(count) 个：\(names.sorted().joined(separator: ", "))"
        emit(ProbeEvent(step: .afc, state: .passed("\(entriesText)；\(sizeText)")))
    }

    // MARK: - Helpers

    /// When cancellation was requested between steps, mark this and every later
    /// step skipped so the UI does not stay in a stale state.
    private static func cancelRemaining(from step: StepID,
                                        shouldCancel: () -> Bool,
                                        emit: @escaping (ProbeEvent) -> Void,
                                        log: @escaping (String) -> Void) -> Bool {
        guard shouldCancel() else { return false }
        log("probe cancelled before \(step.rawValue)")
        let all = StepID.allCases
        guard let start = all.firstIndex(of: step) else { return true }
        for remaining in all[start...] {
            emit(ProbeEvent(step: remaining, state: .skipped("已取消")))
        }
        return true
    }

    private static func logRSDIdentity(handshake: OpaquePointer, log: @escaping (String) -> Void) {
        var uuidPtr: UnsafeMutablePointer<CChar>? = nil
        if let err = rsd_get_uuid(handshake, &uuidPtr) {
            let detail = describe(err)
            idevice_error_free(err)
            log("rsd_get_uuid failed: \(detail)")
        } else if let uuidPtr {
            log("RSD UUID=\(String(cString: uuidPtr))")
            rsd_free_string(uuidPtr)
        }
    }

    private static func lockdownString(client: OpaquePointer, key: String, domain: String?,
                                       log: @escaping (String) -> Void) -> String? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err {
            log("lockdownd_get_value \(key)\(domain.map { " [\($0)]" } ?? "") failed: \(describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let value else { return nil }
        defer { plist_free(value) }
        var stringPtr: UnsafeMutablePointer<CChar>? = nil
        plist_get_string_val(value, &stringPtr)
        guard let stringPtr else { return nil }
        let result = String(cString: stringPtr)
        plist_mem_free(stringPtr)
        log("lockdown \(key)=\(result)")
        return result
    }

    private static func lockdownData(client: OpaquePointer, key: String, domain: String?,
                                     log: @escaping (String) -> Void) -> Data? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err {
            log("lockdownd_get_value \(key)\(domain.map { " [\($0)]" } ?? "") failed: \(describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let value else { return nil }
        defer { plist_free(value) }
        var dataPtr: UnsafeMutablePointer<CChar>? = nil
        var length: UInt64 = 0
        plist_get_data_val(value, &dataPtr, &length)
        guard let dataPtr else { return nil }
        let result = Data(bytes: dataPtr, count: Int(length))
        plist_mem_free(dataPtr)
        log("lockdown \(key)=\(result.count) 字节")
        return result
    }

    private static func lockdownUInt(client: OpaquePointer, key: String, domain: String?,
                                     log: @escaping (String) -> Void) -> UInt64? {
        var value: plist_t? = nil
        let err = fetchLockdownValue(client: client, key: key, domain: domain, value: &value)
        if let err {
            log("lockdownd_get_value \(key)\(domain.map { " [\($0)]" } ?? "") failed: \(describe(err))")
            idevice_error_free(err)
            return nil
        }
        guard let value else { return nil }
        defer { plist_free(value) }
        var number: UInt64 = 0
        plist_get_uint_val(value, &number)
        log("lockdown \(key)=\(number)")
        return number
    }

    private static func fetchLockdownValue(client: OpaquePointer, key: String, domain: String?,
                                           value: inout plist_t?) -> UnsafeMutablePointer<IdeviceFfiError>? {
        key.withCString { keyPtr in
            if let domain {
                return domain.withCString { domainPtr in
                    lockdownd_get_value(client, keyPtr, domainPtr, &value)
                }
            }
            return lockdownd_get_value(client, keyPtr, nil, &value)
        }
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

    private static func failMessage(_ step: StepID, _ title: String,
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
