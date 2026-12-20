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

/// Replace the SINF `priv` record with `clear` re-encrypted under `credentialHex`.
private func replacingPriv(original: Data, clear: [UInt8], credentialHex: String,
                           outName: [UInt8], iviv: [UInt8], trailerLength: Int) throws -> Data {
    var padded = clear
    while padded.count % 16 != 0 { padded.append(0) }
    let credential = try SINFProcessor.credentialBytes(credentialHex)
    let key = Data(SINFKeybagCrypto.xorCredential(credential))
    let iv = try SINFKeybagCrypto.md5(Data(outName + iviv))
    var priv = Array(try SINFKeybagCrypto.aes128CBC(Data(padded), key: key, iv: iv, encrypt: true))
    if trailerLength == 8 {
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

/// A SINF whose `priv` is wrapped under a different account credential (outer selector unchanged).
private func foreignCredentialSINF(original: Data, decrypted: SINFDecrypted,
                                   foreignCredentialHex: String) throws -> Data {
    try replacingPriv(original: original, clear: decrypted.clear, credentialHex: foreignCredentialHex,
                      outName: Array(decrypted.name.utf8), iviv: decrypted.iviv,
                      trailerLength: decrypted.trailerLength)
}

/// A SINF with the inner `vers` and `key ` atoms swapped, to exercise layout validation
/// that does not rely on fixed byte offsets.
private func reorderedAtomsSINF(original: Data, credentialHex: String,
                                decrypted: SINFDecrypted) throws -> Data {
    let clear = decrypted.clear
    let atoms = try SINFAtomCodec.parseInner(clear)
    guard let vers = atoms.first(where: { $0.type == "vers" }),
          let workKey = atoms.first(where: { $0.type == "key " }) else {
        throw IPAPersonalizerError.sinfMalformed("sample inner atoms missing")
    }
    let aStart = vers.payloadOffset - 8
    let aEnd = vers.payloadOffset + vers.declaredPayloadLength
    let bStart = workKey.payloadOffset - 8
    let bEnd = workKey.payloadOffset + workKey.declaredPayloadLength
    guard aEnd <= bStart else {
        throw IPAPersonalizerError.sinfMalformed("unexpected inner atom order")
    }
    let before = Array(clear[..<aStart])
    let a = Array(clear[aStart..<aEnd])
    let middle = Array(clear[aEnd..<bStart])
    let b = Array(clear[bStart..<bEnd])
    let after = Array(clear[bEnd...])
    let reordered = before + b + middle + a + after
    return try replacingPriv(original: original, clear: reordered, credentialHex: credentialHex,
                             outName: Array(decrypted.name.utf8), iviv: decrypted.iviv,
                             trailerLength: decrypted.trailerLength)
}

/// A SINF with 4-byte inner `user`/`key ` selector atoms inserted before the
/// existing atoms, as some App Store packages have.
private func innerSelectorSINF(original: Data, credentialHex: String,
                               decrypted: SINFDecrypted) throws -> Data {
    let clear = decrypted.clear
    let atoms = try SINFAtomCodec.parseInner(clear)
    guard let first = atoms.first, let last = atoms.last else {
        throw IPAPersonalizerError.sinfMalformed("sample inner atoms missing")
    }
    let firstStart = first.payloadOffset - 8
    let lastEnd = last.payloadOffset + last.payloadLength
    let before = Array(clear[..<firstStart])
    let rest = Array(clear[firstStart..<lastEnd])
    func atom(_ type: String, _ payload: [UInt8]) -> [UInt8] {
        let size = UInt32(8 + payload.count)
        return [UInt8((size >> 24) & 0xFF), UInt8((size >> 16) & 0xFF),
                UInt8((size >> 8) & 0xFF), UInt8(size & 0xFF)]
            + Array(type.utf8) + payload
    }
    let added = atom("user", [0x11, 0x22, 0x33, 0x44]) + atom("key ", [0x00, 0x00, 0x00, 0x02])
    let newClear = before + added + rest
    return try replacingPriv(original: original, clear: newClear, credentialHex: credentialHex,
                             outName: Array(decrypted.name.utf8), iviv: decrypted.iviv,
                             trailerLength: decrypted.trailerLength)
}

/// A SINF whose outer `priv` payload is truncated to a malformed length.
private func truncatedPrivSINF(original: Data) throws -> Data {
    let bytes = [UInt8](original)
    let roots = try SINFAtomCodec.parse(bytes)
    var rootChildren = try SINFAtomCodec.parse(roots[0].payload)
    let schiIndex = rootChildren.firstIndex(where: { $0.type == "schi" })!
    var schiAtoms = try SINFAtomCodec.parse(rootChildren[schiIndex].payload)
    let privIndex = schiAtoms.firstIndex(where: { $0.type == "priv" })!
    schiAtoms[privIndex].payload = Array(schiAtoms[privIndex].payload.prefix(20))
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

    // 无效格式的源凭证应被忽略，不能阻断 c1f2 流程
    let invalidSource = try SINFProcessor.process(sinfData: inputSINF,
                                                  credentialHex: IPAPersonalizer.credentialHex,
                                                  sourceCredentialHex: "not-a-credential",
                                                  log: { _ in })
    expect(!invalidSource.modified, "invalid source credential is ignored for c1f2 SINF")
    let invalidSourceResult = try IPAPersonalizer.personalize(ipaURL: sampleURL, outputURL: outputURL,
                                                             sourceCredentialHex: "not-a-credential",
                                                             log: { _ in })
    expect(invalidSourceResult.skippedSINFs == 1 && invalidSourceResult.modifiedSINFs == 0,
           "invalid source credential does not block personalizer")

    // 4 字节内层 selector 排在 16 字节 work key 前：不能误判为缺少 work key
    let withInnerSelectors = try innerSelectorSINF(original: inputSINF,
                                                   credentialHex: IPAPersonalizer.credentialHex,
                                                   decrypted: originalDec)
    let innerSelectorDec = try SINFProcessor.decrypt(sinfData: withInnerSelectors,
                                                     credentialHex: IPAPersonalizer.credentialHex)
    expect(innerSelectorDec.clear.count > 0, "inner selector atoms accepted by layout validation")
    let innerSelectorOutcome = try SINFProcessor.process(sinfData: withInnerSelectors,
                                                         credentialHex: IPAPersonalizer.credentialHex,
                                                         log: { _ in })
    expect(innerSelectorOutcome.modified, "non-target inner selector SINF is rewritten")
    let innerSelectorCheck = try SINFProcessor.decrypt(sinfData: innerSelectorOutcome.data,
                                                       credentialHex: IPAPersonalizer.credentialHex)
    expect(innerSelectorCheck.user == SINFProcessor.targetUser
            && innerSelectorCheck.key == SINFProcessor.targetKey,
           "inner selector SINF selector rewritten to target")

    // 结构错误不能被源凭证回退掩盖成“凭证不匹配”
    let malformed = try truncatedPrivSINF(original: inputSINF)
    do {
        _ = try SINFProcessor.process(sinfData: malformed,
                                      credentialHex: IPAPersonalizer.credentialHex,
                                      sourceCredentialHex: "00112233445566778899aabbccddeeff",
                                      log: { _ in })
        failures += 1
        print("FAIL - malformed SINF should throw")
    } catch {
        let privParts = L("priv 长度不受支持（%d 字节）").components(separatedBy: "%d")
        expect(privParts.count == 2
               && error.localizedDescription.contains(privParts[0])
               && error.localizedDescription.contains(privParts[1]),
               "malformed SINF error not masked by source credential")
    }

    // 错误 credential 必须给出指定中文错误
    do {
        _ = try SINFProcessor.process(sinfData: inputSINF, credentialHex: "00000000000000000000000000000000", log: { _ in })
        failures += 1
        print("FAIL - wrong credential should throw")
    } catch {
        expect(error.localizedDescription == L("该 IPA 的 SINF 不是 c1f2 凭证加密"), "wrong credential error message")
    }

    // 非 c1f2 加密的 SINF：没有源凭证必须拒绝；提供源凭证后应先用 c1f2 解失败、再用源凭证解，并用 c1f2 重包
    let foreignHex = "00112233445566778899aabbccddeeff"
    let foreign = try foreignCredentialSINF(original: inputSINF, decrypted: originalDec, foreignCredentialHex: foreignHex)
    do {
        _ = try SINFProcessor.process(sinfData: foreign, credentialHex: IPAPersonalizer.credentialHex, log: { _ in })
        failures += 1
        print("FAIL - foreign credential SINF without source credential should throw")
    } catch {
        expect(error.localizedDescription == L("该 IPA 的 SINF 不是 c1f2 凭证加密"), "foreign SINF rejected without source credential")
    }
    let foreignOutcome = try SINFProcessor.process(sinfData: foreign,
                                                   credentialHex: IPAPersonalizer.credentialHex,
                                                   sourceCredentialHex: foreignHex,
                                                   log: { _ in })
    expect(foreignOutcome.modified, "foreign SINF rewrapped with target credential")
    let foreignDec = try SINFProcessor.decrypt(sinfData: foreignOutcome.data, credentialHex: IPAPersonalizer.credentialHex)
    expect(foreignDec.user == SINFProcessor.targetUser && foreignDec.key == SINFProcessor.targetKey,
           "foreign SINF selector is target")
    expect(foreignDec.name == "Anonymous", "foreign SINF name is Anonymous")
    expect(foreignDec.clear == originalDec.clear, "foreign SINF clear (work key/rights) preserved")
    do {
        _ = try SINFProcessor.process(sinfData: foreign,
                                      credentialHex: IPAPersonalizer.credentialHex,
                                      sourceCredentialHex: "ffffffffffffffffffffffffffffffff",
                                      log: { _ in })
        failures += 1
        print("FAIL - wrong source credential should throw")
    } catch {
        expect(error.localizedDescription == L("该 IPA 的 SINF 无法用 c1f2 或提供的源凭证解密"),
               "wrong source credential error message")
    }

    // 内部 atom 顺序不同（vers 与 key 互换）：不能依赖固定偏移校验
    let reordered = try reorderedAtomsSINF(original: inputSINF,
                                           credentialHex: IPAPersonalizer.credentialHex,
                                           decrypted: originalDec)
    let reorderedDec = try SINFProcessor.decrypt(sinfData: reordered, credentialHex: IPAPersonalizer.credentialHex)
    let reorderedAtoms = try SINFAtomCodec.parseInner(reorderedDec.clear)
    expect(reorderedAtoms.first?.type == "key ", "reordered inner atoms detected by name")
    let reorderedOutcome = try SINFProcessor.process(sinfData: reordered,
                                                     credentialHex: IPAPersonalizer.credentialHex,
                                                     log: { _ in })
    expect(!reorderedOutcome.modified, "reordered target SINF is skipped without modification")
    let reorderedCheck = try SINFProcessor.decrypt(sinfData: reorderedOutcome.data,
                                                   credentialHex: IPAPersonalizer.credentialHex)
    expect(reorderedCheck.clear == reorderedDec.clear, "reordered SINF skipped payload unchanged")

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
        expect(error.localizedDescription == L("仅支持 App Store 下架的加密 IPA；未加密或已解密的 IPA 不提供安装"), "unencrypted IPA rejected")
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
        expect(error.localizedDescription == String(format: L("IPA 包含不安全的路径：%@"), "Payload/../../evil.txt"), "path traversal rejected")
    }
    let duplicateURL = tempDir.appendingPathComponent("fpsync-ipa-dup-\(UUID().uuidString).ipa")
    defer { try? FileManager.default.removeItem(at: duplicateURL) }
    try makeStoredZip(names: ["a.txt", "a.txt"]).write(to: duplicateURL)
    do {
        _ = try ZipArchive(url: duplicateURL)
        failures += 1
        print("FAIL - duplicate entry should throw")
    } catch {
        expect(error.localizedDescription == String(format: L("IPA 包含重复条目：%@"), "a.txt"), "duplicate entry rejected")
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
