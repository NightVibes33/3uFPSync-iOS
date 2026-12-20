import Foundation
#if canImport(CommonCrypto)
import CommonCrypto
#endif

/// c1f2 SINF priv 记录使用的 MD5 / AES-128-CBC（无 padding）。
enum SINFKeybagCrypto {
    static func md5(_ data: Data) throws -> Data {
        #if canImport(CommonCrypto)
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        data.withUnsafeBytes { raw in
            _ = CC_MD5(raw.baseAddress, CC_LONG(data.count), &digest)
        }
        return Data(digest)
        #else
        // shortcut: 非 Apple 平台没有 CommonCrypto；iOS 17 / macOS host 测试均走上面的实现。
        throw IPAPersonalizerError.cryptoFailed(L("当前平台缺少 CommonCrypto"))
        #endif
    }

    static func aes128CBC(_ data: Data, key: Data, iv: Data, encrypt: Bool) throws -> Data {
        guard key.count == 16, iv.count == 16 else {
            throw IPAPersonalizerError.cryptoFailed(L("AES-128-CBC 需要 16 字节密钥和 16 字节 IV"))
        }
        guard data.count % 16 == 0 else {
            throw IPAPersonalizerError.cryptoFailed(String(format: L("AES-128-CBC 无 padding 模式要求数据长度为 16 的倍数（当前 %d）"), Int(data.count)))
        }
        if data.isEmpty { return Data() }
        #if canImport(CommonCrypto)
        let byteCount = data.count
        var output = Data(count: byteCount)
        var moved = 0
        var status: CCCryptorStatus = 0
        key.withUnsafeBytes { keyRaw in
            iv.withUnsafeBytes { ivRaw in
                data.withUnsafeBytes { inRaw in
                    output.withUnsafeMutableBytes { outRaw in
                        // options 传 0：CBC 且不加 padding（CCCrypt 只在 kCCOptionPKCS7Padding 时补块）。
                        status = CCCrypt(
                            CCOperation(encrypt ? kCCEncrypt : kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(0),
                            keyRaw.baseAddress,
                            key.count,
                            ivRaw.baseAddress,
                            inRaw.baseAddress,
                            byteCount,
                            outRaw.baseAddress,
                            byteCount,
                            &moved
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess, moved == byteCount else {
            throw IPAPersonalizerError.cryptoFailed(String(format: L("CCCrypt 返回状态 %d"), Int(status)))
        }
        return output
        #else
        throw IPAPersonalizerError.cryptoFailed(L("当前平台缺少 CommonCrypto"))
        #endif
    }

    static func xorCredential(_ credential: Data) -> Data {
        Data(credential.map { $0 ^ 0x30 })
    }
}
