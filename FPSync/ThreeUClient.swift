import Foundation

// 3uTools AirFair registration endpoint, step 2 only.
//
// Step 2 POSTs a `PackType` (encoding/CRC in Shared/ThreeUPack.swift) carrying
// the ASCII UDID (no dashes) to a2-s.3u.com and receives type 0x64cb:
// `u32 value + u32 len + Grappa`. That Grappa goes into ATC's `RequestingSync`.
//
// Deliberately probe-only: no step 3, no afsync.rs / 3utools.acc writes.
enum ThreeUClient {
    typealias Step2Result = ThreeUPack.Step2Result
    typealias Failure = ThreeUPack.Failure

    private static let endpoint = URL(string: "https://a2-s.3u.com?pc_vs=9.01.010")!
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
        let region = ThreeUPack.step2Region(udidHex: hex)
        let body = ThreeUPack.makePack(region: region, kind: ThreeUPack.step2RequestKind)
        log("3u step2 POST \(endpoint.absoluteString) udid=\(dashed(hex)) body=\(body.count) 字节")

        let response = try post(body: body, label: "step2", log: log)
        let result = try ThreeUPack.parseStep2Response(response)
        if !result.crcMatches {
            log("3u step2 WARN CRC 不匹配（继续解析）")
        }
        log(String(format: "step2 响应值=0x%08x grappa=%d 字节 %@",
                   result.value, result.grappa.count, hexPrefix(result.grappa)))
        return result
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
