import Foundation

/// ATC frame encoding: 4-byte little-endian length + binary plist.
/// Foundation-only so frame splitting can be tested on the host.
enum AtcFraming {
    static let maxFrameLength = 16 * 1024 * 1024

    enum ExtractResult {
        case frame([String: Any])
        case needMore
        case invalid(String)
    }

    static func encode(command: String, session: Int, params: [String: Any]?) throws -> Data {
        var message: [String: Any] = ["Command": command, "Session": session]
        if let params { message["Params"] = params }
        let body = try PropertyListSerialization.data(
            fromPropertyList: message, format: .binary, options: 0)
        var frame = Data()
        let count = body.count
        frame.append(UInt8(truncatingIfNeeded: count))
        frame.append(UInt8(truncatingIfNeeded: count >> 8))
        frame.append(UInt8(truncatingIfNeeded: count >> 16))
        frame.append(UInt8(truncatingIfNeeded: count >> 24))
        frame.append(body)
        return frame
    }

    /// Pop one complete frame from `pending` if available.
    static func extract(from pending: inout Data) -> ExtractResult {
        guard pending.count >= 4 else { return .needMore }
        let base = pending.startIndex
        let length = UInt32(pending[base])
            | (UInt32(pending[base + 1]) << 8)
            | (UInt32(pending[base + 2]) << 16)
            | (UInt32(pending[base + 3]) << 24)
        guard length > 0, Int(length) <= maxFrameLength else {
            return .invalid(String(format: L("帧长度异常：%d"), Int(length)))
        }
        guard pending.count >= 4 + Int(length) else { return .needMore }
        let start = pending.startIndex
        let body = pending.subdata(in: (start + 4)..<(start + 4 + Int(length)))
        pending.removeFirst(4 + Int(length))
        do {
            let plist = try PropertyListSerialization.propertyList(
                from: body, options: [], format: nil)
            guard let dict = plist as? [String: Any] else {
                return .invalid(String(format: L("不是字典 plist（%d 字节）"), Int(body.count)))
            }
            return .frame(dict)
        } catch {
            return .invalid(String(format: L("plist 解析失败：%@"), String(error.localizedDescription)))
        }
    }
}
