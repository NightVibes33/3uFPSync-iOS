import Foundation

// 3uTools AirFair registration endpoint, step 2 + step 3.
//
// Step 2 POSTs a `PackType` (encoding/CRC in Shared/ThreeUPack.swift) carrying
// the ASCII UDID (no dashes) to a2-s.3u.com and receives type 0x64cb:
// `u32 value + u32 len + Grappa`. That Grappa goes into ATC's `RequestingSync`.
//
// Step 3 POSTs type 0x64cc with FairPlay info, the step-2 value, the
// ReadyForSync Grappa and `/AirFair/sync/afsync.rq(.sig)`, and receives type
// 0x64cd: `u32 rs_len + rs`, `u32 sig_len + sig`, `u32 numbers_len + numbers`.
//
// Both requests share one URLSession and the `Set-Cookie` values (e.g.
// `asi=1`) returned by step 2. Cookies are parsed and replayed manually for
// determinism, while `httpShouldSetCookies` stays enabled as well.
final class ThreeUClient {
    typealias Step2Result = ThreeUPack.Step2Result
    typealias Step3Result = ThreeUPack.Step3Result
    typealias Failure = ThreeUPack.Failure

    private static let endpoint = URL(string: "https://a2-s.3u.com?pc_vs=9.01.010")!
    private static let userAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        + "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

    private let session: URLSession
    private var cookieOrder: [String] = []
    private var cookieValues: [String: String] = [:]

    init() {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 25
        config.httpShouldSetCookies = true
        config.httpCookieAcceptPolicy = .always
        session = URLSession(configuration: config)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    // MARK: - Step 2

    func step2(udid: String, log: @escaping (String) -> Void) throws -> Step2Result {
        guard let hex = ThreeUPack.normalizedUDIDHex(udid) else {
            throw Failure(message: String(format: L("UDID 不是十六进制：%@"), String(udid)))
        }
        let region = ThreeUPack.step2Region(udidHex: hex)
        let body = ThreeUPack.makePack(region: region, kind: ThreeUPack.step2RequestKind)
        log(String(format: L("3u step2 POST %@ udid=%@ body=%d 字节"), String(Self.endpoint.absoluteString), String(ThreeUPack.maskedUDID(hex)), Int(body.count)))

        let response = try post(body: body, label: "step2", log: log)
        let result = try ThreeUPack.parseStep2Response(response)
        if !result.crcMatches {
            log(L("3u step2 WARN CRC 不匹配（继续解析）"))
        }
        log(String(format: L("step2 响应值=0x%08x grappa=%ld 字节 "), result.value, result.grappa.count)
            + Self.hexPrefix(result.grappa))
        return result
    }

    /// Convenience for callers that only need a one-shot step 2.
    /// (The extra defaulted parameter keeps the static selector distinct from
    /// the instance `step2(udid:log:)`; call sites still pass just udid + log.)
    static func step2(udid: String, log: @escaping (String) -> Void,
                      client: ThreeUClient = ThreeUClient()) throws -> Step2Result {
        try client.step2(udid: udid, log: log)
    }

    // MARK: - Step 3

    func step3(deviceType: UInt32,
               keyTypeSupport: UInt32,
               step2Value: UInt32,
               udid: String,
               certificate: Data,
               readyGrappa: Data,
               rq: Data,
               rqSig: Data,
               log: @escaping (String) -> Void) throws -> Step3Result {
        let region = try ThreeUPack.buildStep3Region(
            deviceType: deviceType,
            keyTypeSupport: keyTypeSupport,
            step2Value: step2Value,
            udidHex: udid,
            certificate: certificate,
            readyGrappa: readyGrappa,
            rq: rq,
            rqSig: rqSig)
        let body = ThreeUPack.makePack(region: region, kind: ThreeUPack.step3RequestKind)
        log(String(format: L("3u step3 POST %@ type=%u key=%u step2=0x%08x cert=%d readyGrappa=%d rq=%d rqSig=%d body=%d 字节"),
                   Self.endpoint.absoluteString, deviceType, keyTypeSupport, step2Value,
                   certificate.count, readyGrappa.count, rq.count, rqSig.count, body.count))

        let response = try post(body: body, label: "step3", log: log)
        let result = try ThreeUPack.parseStep3Response(response)
        if !result.crcMatches {
            log(L("3u step3 WARN CRC 不匹配（继续解析）"))
        }
        log(String(format: L("step3 响应 rs=%d 字节 rs.sig=%d 字节 numbers=%d 字节"), Int(result.rs.count), Int(result.rsSig.count), Int(result.numbers.count)))
        return result
    }

    // MARK: - Helpers

    private static func hexPrefix(_ data: Data, _ count: Int = 16) -> String {
        data.prefix(count).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Cookies

    private var cookieHeader: String {
        cookieOrder.compactMap { name in
            guard let value = cookieValues[name] else { return nil }
            return "\(name)=\(value)"
        }.joined(separator: "; ")
    }

    /// Parse one or more comma-joined `Set-Cookie` header values and keep
    /// only `name=value` pairs (attributes such as `Path` / `Expires` ignored).
    private func storeCookies(from header: String) {
        for part in header.components(separatedBy: ",") {
            guard let first = part
                .split(separator: ";", maxSplits: 1, omittingEmptySubsequences: false)
                .first else { continue }
            let pair = String(first).trimmingCharacters(in: .whitespacesAndNewlines)
            guard let equals = pair.firstIndex(of: "=") else { continue }
            let name = pair[..<equals].trimmingCharacters(in: .whitespacesAndNewlines)
            let value = pair[pair.index(after: equals)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, !name.contains(where: { $0.isWhitespace }) else { continue }
            if let existing = cookieOrder.firstIndex(of: name) {
                cookieOrder.remove(at: existing)
            }
            cookieOrder.append(name)
            cookieValues[name] = value
        }
    }

    // MARK: - HTTP

    private func post(body: Data, label: String,
                      log: @escaping (String) -> Void) throws -> Data {
        var request = URLRequest(url: Self.endpoint, timeoutInterval: 15)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue(Self.userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("*/*", forHTTPHeaderField: "Accept")
        request.setValue("", forHTTPHeaderField: "Expect")
        let existingCookies = cookieHeader
        if !existingCookies.isEmpty {
            request.setValue(existingCookies, forHTTPHeaderField: "Cookie")
        }

        let semaphore = DispatchSemaphore(value: 0)
        let box = ResponseBox()
        let task = session.dataTask(with: request) { data, response, error in
            box.data = data
            box.error = error
            if let http = response as? HTTPURLResponse {
                box.status = http.statusCode
                for (key, value) in http.allHeaderFields {
                    if let keyString = key as? String,
                       keyString.caseInsensitiveCompare("Set-Cookie") == .orderedSame,
                       let valueString = value as? String {
                        box.setCookieHeaders.append(valueString)
                    }
                }
            }
            semaphore.signal()
        }
        task.resume()
        if semaphore.wait(timeout: .now() + 30) == .timedOut {
            task.cancel()
            throw Failure(message: String(format: L("%@ 请求超时"), String(label)))
        }
        if let error = box.error {
            throw Failure(message: String(format: L("%@ 网络错误：%@"), String(label), String(error.localizedDescription)))
        }
        guard let data = box.data else {
            throw Failure(message: String(format: L("%@ 没有响应数据"), String(label)))
        }
        for header in box.setCookieHeaders {
            storeCookies(from: header)
        }
        log("\(label) HTTP \(box.status) len=\(data.count)"
            + (box.setCookieHeaders.isEmpty ? "" : String(format: L(" set-cookie=%d 条"), Int(box.setCookieHeaders.count)))
            + (cookieOrder.isEmpty ? "" : " cookies=[\(cookieOrder.joined(separator: ","))]"))
        guard (200..<300).contains(box.status) else {
            throw Failure(message: "\(label) HTTP \(box.status)")
        }
        return data
    }

    private final class ResponseBox {
        var data: Data?
        var error: Error?
        var status = 0
        var setCookieHeaders: [String] = []
    }
}
