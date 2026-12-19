import Darwin
import Foundation
import IDevice

// ATC (AirTraffic sync) wire protocol.
//
// Framing is a 4-byte *little-endian* length followed by a binary plist
// (`{Command, Session, Params}`). The device pushes its startup sequence
// (Capabilities → InstalledAssets → AssetMetrics → SyncAllowed) on check-in;
// after `RequestingSync` (session 1) it answers `ReadyForSync` with
// `Params.DeviceInfo.Grappa`. `Ping` must be answered with `Pong`.
//
// The same framing runs over two transports: the RSD shim stream
// (`com.apple.atc.shim.remote`, through the userspace TCP adapter) and a plain
// TCP socket for legacy non-SSL ATC ports.

/// One framed ATC connection. Reads are buffered so a chunk may hold several
/// frames or half a frame.
final class AtcConnection {
    private let readChunk: () -> Data?
    private let writeChunk: (Data) -> String?
    private let log: (String) -> Void
    private var pending = Data()

    /// RSD adapter stream (from `adapter_connect`).
    init(adapterStream: OpaquePointer, log: @escaping (String) -> Void) {
        self.log = log
        self.readChunk = {
            var buffer = [UInt8](repeating: 0, count: 4096)
            var received: UInt = 0
            let err = adapter_recv(adapterStream, &buffer, &received, UInt(buffer.count))
            if let err {
                let detail = AtcConnection.describe(err)
                idevice_error_free(err)
                log("ATC adapter_recv 失败：\(detail)")
                return nil
            }
            if received == 0 { return nil }
            return Data(buffer[0..<Int(received)])
        }
        self.writeChunk = { data in
            let bytes = [UInt8](data)
            let err = bytes.withUnsafeBufferPointer { buf in
                adapter_send(adapterStream, buf.baseAddress, UInt(buf.count))
            }
            if let err {
                let detail = AtcConnection.describe(err)
                idevice_error_free(err)
                return detail
            }
            return nil
        }
    }

    /// Plain TCP socket (legacy pairing, non-SSL ATC). The socket should
    /// already have SO_RCVTIMEO / SO_SNDTIMEO set.
    init(socket: Int32, log: @escaping (String) -> Void) {
        self.log = log
        self.readChunk = {
            var buffer = [UInt8](repeating: 0, count: 4096)
            let n = recv(socket, &buffer, buffer.count, 0)
            if n <= 0 { return nil }
            return Data(buffer[0..<n])
        }
        self.writeChunk = { data in
            let bytes = [UInt8](data)
            var sent = 0
            while sent < bytes.count {
                let n = bytes.withUnsafeBufferPointer { buf -> Int in
                    Darwin.send(socket, buf.baseAddress! + sent, bytes.count - sent, 0)
                }
                if n <= 0 { return "socket send 失败（errno \(errno)）" }
                sent += n
            }
            return nil
        }
    }

    /// Next plist frame, or nil when the peer closes / the socket times out.
    func nextFrame() -> [String: Any]? {
        while true {
            if pending.count >= 4 {
                let base = pending.startIndex
                let length = UInt32(pending[base])
                    | (UInt32(pending[base + 1]) << 8)
                    | (UInt32(pending[base + 2]) << 16)
                    | (UInt32(pending[base + 3]) << 24)
                if length == 0 || length > 16 * 1024 * 1024 {
                    log("ATC 帧长度异常：\(length)")
                    return nil
                }
                if pending.count >= 4 + Int(length) {
                    let start = pending.startIndex
                    let body = pending.subdata(in: (start + 4)..<(start + 4 + Int(length)))
                    pending.removeFirst(4 + Int(length))
                    do {
                        let plist = try PropertyListSerialization.propertyList(
                            from: body, options: [], format: nil)
                        if let dict = plist as? [String: Any] { return dict }
                        log("ATC 收到非字典 plist（\(body.count) 字节）")
                    } catch {
                        log("ATC plist 解析失败：\(error.localizedDescription)")
                        return nil
                    }
                    continue
                }
            }
            guard let chunk = readChunk(), !chunk.isEmpty else { return nil }
            pending.append(chunk)
        }
    }

    /// Send one ATC message. Returns nil on success, an error description otherwise.
    func send(command: String, session: Int, params: [String: Any]?) -> String? {
        var message: [String: Any] = ["Command": command, "Session": session]
        if let params { message["Params"] = params }
        let body: Data
        do {
            body = try PropertyListSerialization.data(
                fromPropertyList: message, format: .binary, options: 0)
        } catch {
            return "编码 ATC plist 失败：\(error.localizedDescription)"
        }
        var frame = Data()
        let count = body.count
        frame.append(UInt8(truncatingIfNeeded: count))
        frame.append(UInt8(truncatingIfNeeded: count >> 8))
        frame.append(UInt8(truncatingIfNeeded: count >> 16))
        frame.append(UInt8(truncatingIfNeeded: count >> 24))
        frame.append(body)
        log("ATC → \(command) session=\(session) \(count) 字节")
        return writeChunk(frame)
    }

    static func describe(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> String {
        let code = err.pointee.code
        if let message = err.pointee.message {
            return "code=\(code) \(String(cString: message))"
        }
        return "code=\(code)"
    }
}

enum AtcHandshake {
    struct Outcome {
        let readyGrappa: Data?
    }

    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// Read startup messages, send `RequestingSync`, wait for `ReadyForSync`.
    /// Never sends `FinishedSyncingMetadata` and never writes anything.
    static func run(connection: AtcConnection, grappa: Data,
                    log: @escaping (String) -> Void) -> Result<Outcome, Failure> {
        // 1. Startup pump. The last message of the check-in burst is SyncAllowed.
        var sawAllowed = false
        for index in 0..<8 {
            guard let message = connection.nextFrame() else {
                log("ATC 启动消息：没有更多数据（第 \(index) 条后停止）")
                break
            }
            let command = message["Command"] as? String ?? "(无 Command)"
            log("ATC ← startup[\(index)] \(summary(message))")
            if command == "Ping" {
                replyPong(connection, to: message, log: log)
                continue
            }
            if command == "Capabilities" {
                if let info = (message["Params"] as? [String: Any])?["GrappaSupportInfo"] {
                    log("ATC Capabilities.GrappaSupportInfo=\(info)")
                }
            }
            if command == "SyncAllowed" {
                sawAllowed = true
                break
            }
        }
        log("ATC 启动序列完成 sawSyncAllowed=\(sawAllowed)")

        // 2. RequestingSync (session 1, keybag-only, step-2 Grappa in HostInfo).
        let params: [String: Any] = [
            "HostInfo": [
                "SyncHostName": "pc",
                "SyncedDataclasses": [String](),
                "Version": "12.6.0.100",
                "Grappa": grappa,
                "LibraryID": "5AC547BA5322B210",
            ],
            "Dataclasses": ["Keybag"],
            "DataclassAnchors": [String: Any](),
        ]
        if let error = connection.send(command: "RequestingSync", session: 1, params: params) {
            return .failure(Failure(message: "发送 RequestingSync 失败：\(error)"))
        }

        // 3. Wait for ReadyForSync, answering keepalive pings on the way.
        for index in 0..<12 {
            guard let message = connection.nextFrame() else {
                log("ATC：等待 ReadyForSync 时没有更多数据")
                break
            }
            let command = message["Command"] as? String ?? "(无 Command)"
            log("ATC ← sync[\(index)] \(summary(message))")
            if command == "Ping" {
                replyPong(connection, to: message, log: log)
                continue
            }
            if command == "SyncFailed" {
                let code = errorCode(from: message).map { "\($0)" } ?? "nil"
                return .failure(Failure(message: "ATC 返回 SyncFailed（ErrorCode \(code)）"))
            }
            if command == "SyncFinished" {
                return .failure(Failure(message: "ATC 返回 SyncFinished，没有进入 ReadyForSync"))
            }
            if command == "ReadyForSync" {
                let params = message["Params"] as? [String: Any]
                let info = params?["DeviceInfo"] as? [String: Any]
                log("ReadyForSync Params keys=\(params?.keys.sorted() ?? [])")
                log("ReadyForSync DeviceInfo keys=\(info?.keys.sorted() ?? [])")
                log("ReadyForSync DataclassAnchors=\(params?["DataclassAnchors"].map { "\($0)" } ?? "[:]")")
                let readyGrappa = info?["Grappa"] as? Data
                if let readyGrappa {
                    log("ReadyForSync DeviceInfo.Grappa=\(readyGrappa.count) 字节 \(hexPrefix(readyGrappa))")
                } else {
                    log("ReadyForSync 里没有 DeviceInfo.Grappa")
                }
                return .success(Outcome(readyGrappa: readyGrappa))
            }
        }
        return .failure(Failure(message: "已发送 RequestingSync，但没等到 ReadyForSync"))
    }

    private static func replyPong(_ connection: AtcConnection, to message: [String: Any],
                                  log: @escaping (String) -> Void) {
        let session = (message["Session"] as? Int) ?? 1
        if let error = connection.send(command: "Pong", session: session, params: nil) {
            log("ATC 回 Pong 失败：\(error)")
        }
    }

    private static func summary(_ message: [String: Any]) -> String {
        let command = message["Command"] as? String ?? "(无 Command)"
        let session = message["Session"].map { "\($0)" } ?? "nil"
        var extra: [String] = []
        if let id = message["Id"] { extra.append("Id=\(id)") }
        if let type = message["Type"] { extra.append("Type=\(type)") }
        if let params = message["Params"] as? [String: Any], !params.isEmpty {
            extra.append("Params=[\(params.keys.sorted().joined(separator: ","))]")
        }
        return "Command=\(command) Session=\(session)"
            + (extra.isEmpty ? "" : " " + extra.joined(separator: " "))
    }

    private static func errorCode(from message: [String: Any]) -> Any? {
        if let params = message["Params"] as? [String: Any], let code = params["ErrorCode"] {
            return code
        }
        return message["ErrorCode"]
    }

    static func hexPrefix(_ data: Data, _ count: Int = 16) -> String {
        data.prefix(count).map { String(format: "%02x", $0) }.joined()
    }
}
