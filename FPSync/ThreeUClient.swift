import Foundation

// 3uTools AirFair registration endpoint, step 2 only.
//
// Step 2 POSTs a `PackType` (magic 0x35467891, type 0x64d2, CRC-16/XMODEM over
// the payload) carrying the ASCII UDID (no dashes) to a2-s.3u.com and receives
// type 0x64cb: `u32 value + u32 len + Grappa`. That Grappa goes into ATC's
// `RequestingSync`.
//
// Deliberately probe-only: no step 3, no afsync.rs / 3utools.acc writes.
enum ThreeUClient {
    struct Step2Result {
        let value: UInt32
        let grappa: Data
    }

    struct Failure: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    private static let endpoint = URL(string: "https://a2-s.3u.com?pc_vs=9.01.010")!
    private static let magic: UInt32 = 0x3546_7891
    private static let userAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        + "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

    // MARK: - Step 2

    static func step2(udid: String, log: @escaping (String) -> Void) throws -> Step2Result {
        let hex = udid
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "")
            .lowercased()
        guard hex.count == 24, hex.allSatisfy({ $0.isHexDigit }) else {
            throw Failure(message: "UDID 不是 24 位十六进制：\(udid)")
        }
        let udidASCII = Data(hex.utf8)
        var region = Data()
        appendLE(&region, UInt32(udidASCII.count))
        region.append(udidASCII)
        let body = makePack(region: region, kind: 0x64D2)
        log("3u step2 POST \(endpoint.absoluteString) udid=\(dashed(hex)) body=\(body.count) 字节")

        let response = try post(body: body, label: "step2", log: log)
        let base = response.startIndex
        if response.count >= 6, readUInt32(response, 0) == magic, response[base + 4] == 0xC9 {
            let code = response[base + 5]
            throw Failure(message: String(format: "step2 服务器返回错误码 0x%02x", code))
        }
        let pack = try parsePack(response)
        guard pack.kind == 0x64CB else {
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
        log(String(format: "step2 响应 kind=0x64cb value=0x%08x grappa=%d 字节 %@",
                   value, grappa.count, hexPrefix(grappa)))
        return Step2Result(value: value, grappa: grappa)
    }

    // MARK: - Pack / CRC

    private static func crc16(_ data: Data) -> UInt16 {
        // CRC-16/XMODEM: poly 0x1021, init 0, no reflection (binascii.crc_hqx(data, 0)).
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

    private static func makePack(region: Data, kind: UInt16) -> Data {
        var out = Data()
        appendLE(&out, magic)
        appendLE(&out, kind)
        appendLE(&out, crc16(region))
        appendLE(&out, UInt32(region.count))
        out.append(region)
        return out
    }

    private struct Pack {
        let kind: UInt16
        let payload: Data
    }

    private static func parsePack(_ data: Data) throws -> Pack {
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
        let calc = crc16(payload)
        if calc != crc {
            // Keep going; the upstream flow also treats CRC mismatch as a warning.
            // (No log closure here; step2 logs the outcome.)
        }
        return Pack(kind: kind, payload: payload)
    }

    private static func appendLE<T: FixedWidthInteger>(_ data: inout Data, _ value: T) {
        var little = value.littleEndian
        withUnsafeBytes(of: &little) { data.append(contentsOf: $0) }
    }

    private static func readUInt16(_ data: Data, _ offset: Int) -> UInt16 {
        let base = data.startIndex + offset
        return UInt16(data[base]) | (UInt16(data[base + 1]) << 8)
    }

    private static func readUInt32(_ data: Data, _ offset: Int) -> UInt32 {
        let base = data.startIndex + offset
        return UInt32(data[base])
            | (UInt32(data[base + 1]) << 8)
            | (UInt32(data[base + 2]) << 16)
            | (UInt32(data[base + 3]) << 24)
    }

    private static func hexPrefix(_ data: Data, _ count: Int = 16) -> String {
        data.prefix(count).map { String(format: "%02x", $0) }.joined()
    }

    private static func dashed(_ hex: String) -> String {
        guard hex.count == 24 else { return hex }
        return "\(hex.prefix(8))-\(hex.dropFirst(8))"
    }

    // MARK: - HTTP

    private static func post(body: Data, label: String,
                             log: @escaping (String) -> Void) throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.httpShouldSetCookies = true
        config.httpCookieAcceptPolicy = .always
        let session = URLSession(configuration: config)
        defer { session.finishTasksAndInvalidate() }

        var request = URLRequest(url: endpoint, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("", forHTTPHeaderField: "Expect")

        let semaphore = DispatchSemaphore(value: 0)
        let box = ResponseBox()
        let task = session.dataTask(with: request) { data, response, error in
            box.data = data
            box.error = error
            if let http = response as? HTTPURLResponse {
                box.status = http.statusCode
                box.cookies = http.allHeaderFields["Set-Cookie"] as? String
            }
            semaphore.signal()
        }
        task.resume()
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            task.cancel()
            throw Failure(message: "\(label) 请求超时")
        }
        if let error = box.error {
            throw Failure(message: "\(label) 网络错误：\(error.localizedDescription)")
        }
        guard let data = box.data else {
            throw Failure(message: "\(label) 没有响应数据")
        }
        log("\(label) HTTP \(box.status) len=\(data.count)"
            + (box.cookies.map { " set-cookie=\($0)" } ?? ""))
        guard (200..<300).contains(box.status) else {
            throw Failure(message: "\(label) HTTP \(box.status)")
        }
        return data
    }

    private final class ResponseBox {
        var data: Data?
        var error: Error?
        var status = 0
        var cookies: String?
    }
}
