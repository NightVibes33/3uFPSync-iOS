import Foundation
import Compression

private var failures = 0

private func expect(_ condition: Bool, _ message: String) {
    if condition {
        print("ok - \(message)")
    } else {
        failures += 1
        print("FAIL - \(message)")
    }
}

private func expectThrows(_ label: String, _ body: () throws -> Void) {
    do {
        try body()
        failures += 1
        print("FAIL - \(label) (did not throw)")
    } catch {
        print("ok - \(label)")
    }
}

private func readSINF(_ archive: ZipArchive) throws -> Data {
    guard let index = archive.entries.firstIndex(where: { $0.nameString.lowercased().hasSuffix(".sinf") }) else {
        throw IPAPersonalizerError.sinfMalformed("sample has no sinf")
    }
    return try archive.readEntryPayload(index: index, maxBytes: 16 * 1024 * 1024)
}

/// Build a SINF whose outer selector is non-target but whose priv still decrypts under c1f2.
private func mutatedSINF(original: Data, credentialHex: String) throws -> Data {
    let bytes = [UInt8](original)
    let roots = try SINFAtomCodec.parse(bytes)
    var rootChildren = try SINFAtomCodec.parse(roots[0].payload)
    let schiIndex = rootChildren.firstIndex(where: { $0.type == "schi" })!
    var schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
    let userIndex = schiAtoms.firstIndex(where: { $0.type == "user" })!
    let keyIndex = schiAtoms.firstIndex(where: { $0.type == "key " })!
    schiAtoms[userIndex].payload = [0x11, 0x22, 0x33, 0x44]
    schiAtoms[keyIndex].payload = [0x00, 0x00, 0x00, 0x0A]
    rootChildren[schiIndex].payload = try SINFAtomCodec.serialize(schiAtoms)
    return Data(try SINFAtomCodec.serialize([SINFAtom(type: "sinf", payload: try SINFAtomCodec.serialize(rootChildren))]))
}

/// Build a SINF with target outer selector but an inner old name, re-encrypting priv with c1f2.
private func staleInnerNameSINF(original: Data, credentialHex: String) throws -> Data {
    let decrypted = try SINFProcessor.decrypt(sinfData: original, credentialHex: credentialHex)
    var clear = decrypted.clear
    let innerAtoms = try SINFAtomCodec.parseInner(clear)
    guard let nameAtom = innerAtoms.first(where: { $0.type == "name" }) else {
        throw IPAPersonalizerError.sinfMalformed("sample inner name missing")
    }
    let oldName = Array("OldBuyer".utf8)
    for i in 0..<nameAtom.payloadLength {
        clear[nameAtom.payloadOffset + i] = i < oldName.count ? oldName[i] : 0
    }
    let credential = try SINFProcessor.credentialBytes(credentialHex)
    let key = Data(SINFKeybagCrypto.xorCredential(credential))
    let iv = try SINFKeybagCrypto.md5(Data(Array("Anonymous".utf8) + decrypted.iviv))
    let cipher = try SINFKeybagCrypto.aes128CBC(Data(clear), key: key, iv: iv, encrypt: true)
    var priv = Array(cipher)
    if decrypted.trailerLength == 8 {
        priv.append(contentsOf: [UInt8](repeating: 0, count: 8))
    }
    let bytes = [UInt8](original)
    let roots = try SINFAtomCodec.parse(bytes)
    var rootChildren = try SINFAtomCodec.parse(roots[0].payload)
    let schiIndex = rootChildren.firstIndex(where: { $0.type == "schi" })!
    var schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
    let privIndex = schiAtoms.firstIndex(where: { $0.type == "priv" })!
    schiAtoms[privIndex].payload = priv
    rootChildren[schiIndex].payload = try SINFAtomCodec.serialize(schiAtoms)
    return Data(try SINFAtomCodec.serialize([SINFAtom(type: "sinf", payload: try SINFAtomCodec.serialize(rootChildren))]))
}

/// Re-encrypt the sample SINF priv under another account credential while
/// keeping the outer selector/name unchanged (tests source != target rewrap).
private func reencryptedSINF(original: Data, sourceCredentialHex: String) throws -> Data {
    let decrypted = try SINFProcessor.decrypt(sinfData: original, credentialHex: IPAPersonalizer.credentialHex)
    let bytes = [UInt8](original)
    let roots = try SINFAtomCodec.parse(bytes)
    var rootChildren = try SINFAtomCodec.parse(roots[0].payload)
    let schiIndex = rootChildren.firstIndex(where: { $0.type == "schi" })!
    var schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
    let nameAtom = schiAtoms[schiAtoms.firstIndex(where: { $0.type == "name" })!]
    var nameBytes: [UInt8] = []
    for byte in nameAtom.payload { if byte == 0 { break }; nameBytes.append(byte) }
    let iviv = schiAtoms[schiAtoms.firstIndex(where: { $0.type == "iviv" })!].payload
    let credential = try SINFProcessor.credentialBytes(sourceCredentialHex)
    let key = Data(SINFKeybagCrypto.xorCredential(credential))
    let iv = try SINFKeybagCrypto.md5(Data(nameBytes + iviv))
    let cipher = try SINFKeybagCrypto.aes128CBC(Data(decrypted.clear), key: key, iv: iv, encrypt: true)
    var priv = Array(cipher)
    if decrypted.trailerLength == 8 {
        priv.append(contentsOf: [UInt8](repeating: 0, count: 8))
    }
    schiAtoms[schiAtoms.firstIndex(where: { $0.type == "priv" })!].payload = priv
    rootChildren[schiIndex].payload = try SINFAtomCodec.serialize(schiAtoms)
    return Data(try SINFAtomCodec.serialize([SINFAtom(type: "sinf", payload: try SINFAtomCodec.serialize(rootChildren))]))
}

private func testLE16(_ value: UInt16) -> Data {
    Data([UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF)])
}

private func testLE32(_ value: UInt32) -> Data {
    Data([UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF), UInt8((value >> 16) & 0xFF), UInt8((value >> 24) & 0xFF)])
}

/// Minimal stored ZIP with given entry names (no compression).
private func makeStoredZip(names: [String]) -> Data {
    var out = Data()
    var central = Data()
    let rawNames = names.map { Data($0.utf8) }
    var offsets: [UInt32] = []
    for name in rawNames {
        offsets.append(UInt32(out.count))
        out.append(testLE32(0x04034B50))
        out.append(testLE16(20))
        out.append(testLE16(0))
        out.append(testLE16(0))
        out.append(testLE16(0))
        out.append(testLE16(0))
        out.append(testLE32(0))
        out.append(testLE32(0))
        out.append(testLE32(0))
        out.append(testLE16(UInt16(name.count)))
        out.append(testLE16(0))
        out.append(name)
    }
    let cdOffset = UInt32(out.count)
    for (i, name) in rawNames.enumerated() {
        central.append(testLE32(0x02014B50))
        central.append(testLE16(20))
        central.append(testLE16(20))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE32(0))
        central.append(testLE32(0))
        central.append(testLE32(0))
        central.append(testLE16(UInt16(name.count)))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE16(0))
        central.append(testLE32(0))
        central.append(testLE32(offsets[i]))
        central.append(name)
    }
    out.append(central)
    out.append(testLE32(0x06054B50))
    out.append(testLE16(0))
    out.append(testLE16(0))
    out.append(testLE16(UInt16(rawNames.count)))
    out.append(testLE16(UInt16(rawNames.count)))
    out.append(testLE32(UInt32(central.count)))
    out.append(testLE32(cdOffset))
    out.append(testLE16(0))
    return out
}

private func tempDirForTests() -> URL {
    URL(fileURLWithPath: NSTemporaryDirectory())
}

private func runTests() throws {
    let repoRoot = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
    let sampleURL = repoRoot.appendingPathComponent("Resources/LocalDevVPN_1.3.0.c1f2.ipa")
    expect(FileManager.default.fileExists(atPath: sampleURL.path), "sample IPA exists at Resources/LocalDevVPN_1.3.0.c1f2.ipa")
    guard FileManager.default.fileExists(atPath: sampleURL.path) else { return }

    let outputURL = URL(fileURLWithPath: NSTemporaryDirectory())
        .appendingPathComponent("fpsync-ipa-test-\(UUID().uuidString).ipa")
    defer { try? FileManager.default.removeItem(at: outputURL) }

    var logs: [String] = []
    let result = try IPAPersonalizer.personalize(ipaURL: sampleURL, outputURL: outputURL, log: { logs.append($0) })
    expect(result.totalSINFs == 1, "sample has 1 SINF")
    expect(result.modifiedSINFs == 0 && result.skippedSINFs == 1, "sample SINF already target: modified=0 skipped=1")
    expect(result.bundleIdentifier == "com.jkcoxson.LocalDevVPN", "bundle identifier parsed from Info.plist")
    expect(result.displayName == "LocalDevVPN", "display name parsed from Info.plist")
    expect(FileManager.default.fileExists(atPath: outputURL.path), "output IPA written")

    // 输出覆盖已有文件
    let second = try IPAPersonalizer.personalize(ipaURL: sampleURL, outputURL: outputURL, log: { _ in })
    expect(second.totalSINFs == 1 && second.skippedSINFs == 1, "second run overwrites existing output")

    let inputArchive = try ZipArchive(url: sampleURL)
    defer { inputArchive.close() }
    let outputArchive = try ZipArchive(url: outputURL)
    defer { outputArchive.close() }

    expect(outputArchive.entries.count == inputArchive.entries.count, "entry count preserved")
    var orderMatches = true
    for (input, output) in zip(inputArchive.entries, outputArchive.entries) {
        if input.name != output.name || input.modTime != output.modTime || input.modDate != output.modDate
            || input.externalAttributes != output.externalAttributes || input.extra != output.extra
            || input.method != output.method || input.uncompressedSize != output.uncompressedSize {
            orderMatches = false
        }
        expect(output.flags & 0x0008 == 0, "data-descriptor flag cleared: \(output.nameString)")
    }
    expect(orderMatches, "entry order, names, times, attrs and methods preserved")

    let inputSINF = try readSINF(inputArchive)
    let outputSINF = try readSINF(outputArchive)
    let originalDec = try SINFProcessor.decrypt(sinfData: inputSINF, credentialHex: IPAPersonalizer.credentialHex)
    let outputDec = try SINFProcessor.decrypt(sinfData: outputSINF, credentialHex: IPAPersonalizer.credentialHex)
    expect(outputDec.user == SINFProcessor.targetUser && outputDec.key == SINFProcessor.targetKey, "output selector is e3cfae50/00000002")
    expect(outputDec.name == "Anonymous", "output name is Anonymous")
    expect(outputDec.clear == originalDec.clear, "skipped SINF keeps identical priv/clear")

    let infoIndex = outputArchive.entries.firstIndex(where: { $0.nameString == "Payload/LocalDevVPN.app/Info.plist" })!
    let inputInfo = try inputArchive.readEntryPayload(index: infoIndex, maxBytes: 8 * 1024 * 1024)
    let outputInfo = try outputArchive.readEntryPayload(index: infoIndex, maxBytes: 8 * 1024 * 1024)
    expect(inputInfo == outputInfo, "unmodified Info.plist payload preserved")

    // 非目标 selector 的 SINF：必须重写 priv 并保留 work key 与其余 clear 内容
    let mutated = try mutatedSINF(original: inputSINF, credentialHex: IPAPersonalizer.credentialHex)
    let outcome = try SINFProcessor.process(sinfData: mutated, credentialHex: IPAPersonalizer.credentialHex, log: { _ in })
    expect(outcome.modified, "non-target SINF is modified")
    let newDec = try SINFProcessor.decrypt(sinfData: outcome.data, credentialHex: IPAPersonalizer.credentialHex)
    expect(newDec.user == SINFProcessor.targetUser && newDec.key == SINFProcessor.targetKey, "rewritten selector is target")
    expect(newDec.name == "Anonymous", "rewritten name is Anonymous")
    expect(Array(newDec.clear[24..<40]) == Array(originalDec.clear[24..<40]), "work key bytes 24..<40 preserved")
    expect(newDec.clear == originalDec.clear, "clear content preserved when only outer selector changed")

    // 外层已是目标但内部 name 过期：必须改回内部 name
    let stale = try staleInnerNameSINF(original: inputSINF, credentialHex: IPAPersonalizer.credentialHex)
    let staleOutcome = try SINFProcessor.process(sinfData: stale, credentialHex: IPAPersonalizer.credentialHex, log: { _ in })
    expect(staleOutcome.modified, "stale inner name SINF is modified")
    let staleDec = try SINFProcessor.decrypt(sinfData: staleOutcome.data, credentialHex: IPAPersonalizer.credentialHex)
    expect(staleDec.name == "Anonymous", "outer name remains Anonymous")
    expect(Array(staleDec.clear[24..<40]) == Array(originalDec.clear[24..<40]), "work key preserved after inner name rewrite")
    let staleInner = try SINFAtomCodec.parseInner(staleDec.clear)
    let staleNameAtom = staleInner.first(where: { $0.type == "name" })!
    let staleNameBytes = Array(staleDec.clear[staleNameAtom.payloadOffset..<(staleNameAtom.payloadOffset + staleNameAtom.payloadLength)])
    let firstZero = staleNameBytes.firstIndex(of: 0) ?? staleNameBytes.count
    expect(String(decoding: staleNameBytes[..<firstZero], as: UTF8.self) == "Anonymous", "inner name rewritten to Anonymous")

    // 其它账号凭证加密的 SINF：默认 c1f2 报错；提供原始凭证后可重包到 c1f2
    let foreignCredential = "00112233445566778899aabbccddeeff"
    let foreignSINF = try reencryptedSINF(original: inputSINF, sourceCredentialHex: foreignCredential)
    do {
        _ = try SINFProcessor.process(sinfData: foreignSINF, credentialHex: IPAPersonalizer.credentialHex, log: { _ in })
        failures += 1
        print("FAIL - foreign credential SINF should be rejected with default credential")
    } catch {
        expect(error.localizedDescription == "该 IPA 的 SINF 不是 c1f2 凭证加密", "foreign credential rejected with c1f2 error")
    }
    do {
        _ = try SINFProcessor.process(sinfData: foreignSINF, sourceCredentialHex: "ffffffffffffffffffffffffffffffff",
                                      targetCredentialHex: IPAPersonalizer.credentialHex, log: { _ in })
        failures += 1
        print("FAIL - wrong source credential should throw")
    } catch {
        expect(error.localizedDescription.contains("无法用提供的原始凭证解密"), "wrong source credential error")
    }
    let foreignOutcome = try SINFProcessor.process(sinfData: foreignSINF,
                                                   sourceCredentialHex: foreignCredential,
                                                   targetCredentialHex: IPAPersonalizer.credentialHex,
                                                   log: { _ in })
    expect(foreignOutcome.modified, "foreign credential SINF is rewrapped")
    let foreignDec = try SINFProcessor.decrypt(sinfData: foreignOutcome.data, credentialHex: IPAPersonalizer.credentialHex)
    expect(foreignDec.user == SINFProcessor.targetUser && foreignDec.key == SINFProcessor.targetKey, "rewrapped foreign SINF selector is target")
    expect(foreignDec.name == "Anonymous", "rewrapped foreign SINF name is Anonymous")
    expect(foreignDec.clear == originalDec.clear, "rewrapped foreign SINF preserves clear content")

    // 错误 credential 必须给出指定中文错误
    do {
        _ = try SINFProcessor.process(sinfData: inputSINF, credentialHex: "00000000000000000000000000000000", log: { _ in })
        failures += 1
        print("FAIL - wrong credential should throw")
    } catch {
        expect(error.localizedDescription == "该 IPA 的 SINF 不是 c1f2 凭证加密", "wrong credential error message")
    }

    expectThrows("truncated SINF rejected") {
        _ = try SINFProcessor.process(sinfData: Data(inputSINF.prefix(40)), credentialHex: IPAPersonalizer.credentialHex, log: { _ in })
    }

    // 未加密 / 已解密（无 SINF）IPA 必须拒绝
    let noSinfURL = tempDirForTests().appendingPathComponent("fpsync-ipa-nosinf-\(UUID().uuidString).ipa")
    defer { try? FileManager.default.removeItem(at: noSinfURL) }
    try makeStoredZip(names: ["Payload/Test.app/Info.plist"]).write(to: noSinfURL)
    do {
        _ = try IPAPersonalizer.personalize(ipaURL: noSinfURL, outputURL: outputURL, log: { _ in })
        failures += 1
        print("FAIL - unencrypted IPA should be rejected")
    } catch {
        expect(error.localizedDescription.contains("不提供安装"), "unencrypted IPA rejected")
    }

    // ZIP 异常路径：路径穿越与重复条目必须拒绝
    let tempDir = URL(fileURLWithPath: NSTemporaryDirectory())
    let traversalURL = tempDir.appendingPathComponent("fpsync-ipa-traversal-\(UUID().uuidString).ipa")
    defer { try? FileManager.default.removeItem(at: traversalURL) }
    try makeStoredZip(names: ["Payload/../../evil.txt"]).write(to: traversalURL)
    do {
        _ = try ZipArchive(url: traversalURL)
        failures += 1
        print("FAIL - path traversal should throw")
    } catch {
        expect(error.localizedDescription.contains("不安全的路径"), "path traversal rejected")
    }
    let duplicateURL = tempDir.appendingPathComponent("fpsync-ipa-dup-\(UUID().uuidString).ipa")
    defer { try? FileManager.default.removeItem(at: duplicateURL) }
    try makeStoredZip(names: ["a.txt", "a.txt"]).write(to: duplicateURL)
    do {
        _ = try ZipArchive(url: duplicateURL)
        failures += 1
        print("FAIL - duplicate entry should throw")
    } catch {
        expect(error.localizedDescription.contains("重复条目"), "duplicate entry rejected")
    }
}

do {
    try runTests()
} catch {
    failures += 1
    print("FAIL - unexpected error: \(error.localizedDescription)")
}

if failures > 0 {
    fatalError("\(failures) IPATests failure(s)")
}
print("all IPATests passed")
