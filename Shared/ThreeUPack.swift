import Foundation

/// AirFair PackType encoding used by the 3u step-2 request/response.
/// Foundation-only so the byte layout and CRC can be unit tested on the host.
enum ThreeUPack {
    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    static let magic: UInt32 = 0x3546_7891
    static let step2RequestKind: UInt16 = 0x64D2
    static let step2ResponseKind: UInt16 = 0x64CB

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
            throw Failure(message: "响应包太短（\(data.count) 字节）")
        }
        let magicValue = readUInt32(data, 0)
        guard magicValue == magic else {
            throw Failure(message: String(format: "响应 magic 不对：0x%08x", magicValue))
        }
        let kind = readUInt16(data, 4)
        let crc = readUInt16(data, 6)
        let length = Int(readUInt32(data, 8))
        guard length > 0, data.count >= 12 + length else {
            throw Failure(message: "响应包被截断：header len \(length)，实际 \(data.count - 12)")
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
            throw Failure(message: String(format: "step2 服务器返回错误码 0x%02x", code))
        }
        let pack = try parsePack(response)
        guard pack.kind == step2ResponseKind else {
            throw Failure(message: String(format: "step2 响应类型不对：0x%04x", pack.kind))
        }
        guard pack.payload.count >= 8 else {
            throw Failure(message: "step2 响应太短（\(pack.payload.count) 字节）")
        }
        let value = readUInt32(pack.payload, 0)
        let grappaLength = Int(readUInt32(pack.payload, 4))
        guard grappaLength > 0, 8 + grappaLength <= pack.payload.count else {
            throw Failure(message: "step2 Grappa 长度异常：\(grappaLength)")
        }
        let start = pack.payload.startIndex
        let grappa = pack.payload.subdata(in: (start + 8)..<(start + 8 + grappaLength))
        return Step2Result(value: value, grappa: grappa, crcMatches: pack.crcMatches)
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
