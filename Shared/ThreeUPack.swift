import Foundation

/// AirFair PackType encoding used by the 3u step-2/step-3 requests and responses.
/// Foundation-only so the byte layout and CRC can be unit tested on the host.
enum ThreeUPack {
    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static let magic: UInt32 = 0x3546_7891
    static let step2RequestKind: UInt16 = 0x64D2
    static let step2ResponseKind: UInt16 = 0x64CB
    static let step3RequestKind: UInt16 = 0x64CC
    static let step3ResponseKind: UInt16 = 0x64CD
    static let step3ErrorKind: UInt16 = 0x64CF
    static let step3ErrorCodeKind: UInt16 = 0x64C9

    struct Pack {
        let kind: UInt16
        let payload: Data
        let crcMatches: Bool
    }

    struct Step2Result {
        let value: UInt32
        let grappa: Data
        let crcMatches: Bool
    }

    struct Step3Result {
        let rs: Data
        let rsSig: Data
        let numbers: Data
        let crcMatches: Bool
    }

    /// CRC-16/XMODEM: poly 0x1021, init 0, no reflection (binascii.crc_hqx(data, 0)).
    static func crc16(_ data: Data) -> UInt16 {
        var crc: UInt16 = 0
        for byte in data {
            crc ^= UInt16(byte) << 8
            for _ in 0..<8 {
                if crc & 0x8000 != 0 {
                    crc = (crc << 1) ^ 0x1021
                } else {
                    crc = crc << 1
                }
            }
        }
        return crc
    }

    static func makePack(region: Data, kind: UInt16) -> Data {
        var out = Data()
        appendLE(&out, magic)
        appendLE(&out, kind)
        appendLE(&out, crc16(region))
        appendLE(&out, UInt32(region.count))
        out.append(region)
        return out
    }

    static func parsePack(_ data: Data) throws -> Pack {
        guard data.count >= 12 else {
            throw Failure(message: String(format: L("响应包太短（%d 字节）"), Int(data.count)))
        }
        let magicValue = readUInt32(data, 0)
        guard magicValue == magic else {
            throw Failure(message: String(format: L("响应 magic 不对：0x%08x"), magicValue))
        }
        let kind = readUInt16(data, 4)
        let crc = readUInt16(data, 6)
        let length = Int(readUInt32(data, 8))
        guard length > 0, data.count >= 12 + length else {
            throw Failure(message: String(format: L("响应包被截断：header len %d，实际 %d"), Int(length), Int(data.count - 12)))
        }
        let start = data.startIndex
        let payload = data.subdata(in: (start + 12)..<(start + 12 + length))
        return Pack(kind: kind, payload: payload, crcMatches: crc16(payload) == crc)
    }

    /// Strip dashes and whitespace from a device UDID. Case is preserved: the
    /// 3u endpoint receives exactly the casing the device reports (upstream
    /// only removes dashes, it never lowercases).
    static func normalizedUDIDHex(_ raw: String) -> String? {
        let hex = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "")
        guard !hex.isEmpty, hex.allSatisfy({ $0.isHexDigit }) else { return nil }
        return hex
    }

    /// Mask a UDID for logs: keep the first 8 and last 4 hex characters.
    static func maskedUDID(_ raw: String) -> String {
        let hex = raw.replacingOccurrences(of: "-", with: "")
        guard hex.count > 12 else { return "***" }
        return "\(hex.prefix(8))…\(hex.suffix(4))"
    }

    /// Step-2 region: `u32 len + ASCII UDID` (hex chars, no dashes).
    static func step2Region(udidHex: String) -> Data {
        let ascii = Data(udidHex.utf8)
        var region = Data()
        appendLE(&region, UInt32(ascii.count))
        region.append(ascii)
        return region
    }

    /// Parse a step-2 HTTP response into value + Grappa.
    static func parseStep2Response(_ response: Data) throws -> Step2Result {
        let base = response.startIndex
        if response.count >= 6, readUInt32(response, 0) == magic, response[base + 4] == 0xC9 {
            let code = response[base + 5]
            throw Failure(message: String(format: L("step2 服务器返回错误码 0x%02x"), code))
        }
        let pack = try parsePack(response)
        guard pack.kind == step2ResponseKind else {
            throw Failure(message: String(format: L("step2 响应类型不对：0x%04x"), pack.kind))
        }
        guard pack.payload.count >= 8 else {
            throw Failure(message: String(format: L("step2 响应太短（%d 字节）"), Int(pack.payload.count)))
        }
        let value = readUInt32(pack.payload, 0)
        let grappaLength = Int(readUInt32(pack.payload, 4))
        guard grappaLength > 0, 8 + grappaLength <= pack.payload.count else {
            throw Failure(message: String(format: L("step2 Grappa 长度异常：%d"), Int(grappaLength)))
        }
        let start = pack.payload.startIndex
        let grappa = pack.payload.subdata(in: (start + 8)..<(start + 8 + grappaLength))
        return Step2Result(value: value, grappa: grappa, crcMatches: pack.crcMatches)
    }

    /// Step-3 region (upstream `build_step3_region`), all little-endian:
    /// `u32 deviceType, u32 keyTypeSupport, u32 step2Value,
    ///  u32 len(udidBytes) + udidBytes, u32 len(cert) + cert,
    ///  u32 len(readyGrappa) + readyGrappa, u32 len(rq) + rq,
    ///  u32 len(rqSig) + rqSig`.
    /// The UDID hex string has dashes stripped and is decoded to raw bytes;
    /// uppercase hex is accepted (case of the input does not change the bytes).
    static func buildStep3Region(deviceType: UInt32,
                                 keyTypeSupport: UInt32,
                                 step2Value: UInt32,
                                 udidHex: String,
                                 certificate: Data,
                                 readyGrappa: Data,
                                 rq: Data,
                                 rqSig: Data) throws -> Data {
        let udidBytes = try decodeUDIDHex(udidHex)
        var region = Data()
        appendLE(&region, deviceType)
        appendLE(&region, keyTypeSupport)
        appendLE(&region, step2Value)
        appendLE(&region, UInt32(udidBytes.count))
        region.append(udidBytes)
        appendLE(&region, UInt32(certificate.count))
        region.append(certificate)
        appendLE(&region, UInt32(readyGrappa.count))
        region.append(readyGrappa)
        appendLE(&region, UInt32(rq.count))
        region.append(rq)
        appendLE(&region, UInt32(rqSig.count))
        region.append(rqSig)
        return region
    }

    /// Parse a step-3 HTTP response into `afsync.rs`, its signature and the
    /// auth numbers string. CRC mismatch is reported through `crcMatches`
    /// instead of being fatal, matching upstream `parse_pack`.
    static func parseStep3Response(_ response: Data) throws -> Step3Result {
        let base = response.startIndex
        if response.count >= 6, readUInt32(response, 0) == magic, response[base + 4] == 0xC9 {
            // A well-formed Pack whose kind is 0x64C9 also has 0xC9 in byte 4;
            // only treat the buffer as the raw `magic + 0xC9 + code` error form
            // when it is not such a pack, so the 0x64C9 branch stays reachable.
            let isErrorCodePack: Bool = {
                guard response.count >= 12, readUInt16(response, 4) == step3ErrorCodeKind else {
                    return false
                }
                let length = Int(readUInt32(response, 8))
                return 12 + length <= response.count
            }()
            if !isErrorCodePack {
                let code = response[base + 5]
                throw Failure(message: String(format: L("step3 服务器返回错误码 0x%02x"), code))
            }
        }
        let pack = try parsePack(response)
        switch pack.kind {
        case step3ResponseKind:
            return try parseStep3Success(pack)
        case step3ErrorKind:
            throw Failure(message: String(format: L("step3 服务器返回错误：%@"), String(step3ErrorMessage(from: pack.payload))))
        case step3ErrorCodeKind:
            guard pack.payload.count > 1 else {
                throw Failure(message: String(format: L("step3 服务器返回错误码（region 太短：%d 字节）"), Int(pack.payload.count)))
            }
            let code = pack.payload[pack.payload.startIndex + 1]
            throw Failure(message: String(format: L("step3 服务器返回错误码 0x%02x"), code))
        default:
            throw Failure(message: String(format: L("step3 响应类型不对：0x%04x"), pack.kind))
        }
    }

    private static func decodeUDIDHex(_ raw: String) throws -> Data {
        guard let hex = normalizedUDIDHex(raw) else {
            throw Failure(message: String(format: L("UDID 不是十六进制：%@"), String(raw)))
        }
        guard hex.count % 2 == 0 else {
            throw Failure(message: String(format: L("UDID 十六进制长度为奇数：%d"), Int(hex.count)))
        }
        var bytes = Data(capacity: hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            let pair = hex[index..<next]
            guard let byte = UInt8(pair, radix: 16) else {
                throw Failure(message: String(format: L("UDID 十六进制解码失败：%@"), String(pair)))
            }
            bytes.append(byte)
            index = next
        }
        return bytes
    }

    private static func step3ErrorMessage(from payload: Data) -> String {
        guard payload.count >= 4 else {
            return payload.isEmpty
                ? L("（空响应）")
                : "0x" + payload.map { String(format: "%02x", $0) }.joined()
        }
        let declared = Int(readUInt32(payload, 0))
        let available = payload.count - 4
        let count = min(declared, available)
        let start = payload.startIndex + 4
        let messageData = payload.subdata(in: start..<(start + count))
        if let text = String(data: messageData, encoding: .utf8), !text.isEmpty {
            return text
        }
        return "0x" + payload.map { String(format: "%02x", $0) }.joined()
    }

    private static func parseStep3Success(_ pack: Pack) throws -> Step3Result {
        let payload = pack.payload
        var offset = 0
        func readField(_ label: String) throws -> Data {
            guard offset + 4 <= payload.count else {
                throw Failure(message: String(format: L("step3 响应截断：读取 %@ 长度时越界（region %d 字节）"), String(label), Int(payload.count)))
            }
            let length = Int(readUInt32(payload, offset))
            offset += 4
            guard offset + length <= payload.count else {
                throw Failure(message: String(format: L("step3 响应截断：%@ 声明 %d 字节，剩余 %d"), String(label), Int(length), Int(payload.count - offset)))
            }
            let start = payload.startIndex + offset
            let field = payload.subdata(in: start..<(start + length))
            offset += length
            return field
        }
        let rs = try readField("rs")
        let rsSig = try readField("rs.sig")
        let numbers = try readField("numbers")
        // Trailing bytes after the numbers field are ignored (upstream logs them).
        return Step3Result(rs: rs, rsSig: rsSig, numbers: numbers, crcMatches: pack.crcMatches)
    }

    // MARK: - Little-endian helpers

    private static func appendLE<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
    }

    static func readUInt16(_ data: Data, _ offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return UInt16(data[base]) | (UInt16(data[base + 1]) << 8)
    }

    static func readUInt32(_ data: Data, _ offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return UInt32(data[base])
            | (UInt32(data[base + 1]) << 8)
            | (UInt32(data[base + 2]) << 16)
            | (UInt32(data[base + 3]) << 24)
    }
}
