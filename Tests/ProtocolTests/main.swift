import Darwin
import Foundation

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

// MARK: - CRC-16/XMODEM

let check = ThreeUPack.crc16(Data("123456789".utf8))
expect(check == 0x31C3, "CRC-16/XMODEM check value for 123456789 is 0x31C3 (got \(String(format: "%04x", check)))")

// MARK: - Pack roundtrip

expect(ThreeUPack.normalizedUDIDHex("00008110-000A1C2E0E61801E") == "00008110000A1C2E0E61801E",
       "UDID dashes removed, uppercase hex preserved")
expect(ThreeUPack.normalizedUDIDHex("not-a-udid") == nil, "non-hex UDID rejected")

let udid = "0123456789abcdef01234567"
let region = ThreeUPack.step2Region(udidHex: udid)
expect(ThreeUPack.readUInt32(region, 0) == 24, "step2 region starts with little-endian 24")
expect(region.subdata(in: 4..<28) == Data(udid.utf8), "step2 region carries ASCII UDID")

let body = ThreeUPack.makePack(region: region, kind: ThreeUPack.step2RequestKind)
expect(body.count == 12 + region.count, "pack size is header + region")
expect(ThreeUPack.readUInt32(body, 0) == ThreeUPack.magic, "pack magic")
expect(ThreeUPack.readUInt16(body, 4) == 0x64D2, "pack type is 0x64d2")
expect(ThreeUPack.readUInt16(body, 6) == ThreeUPack.crc16(region), "pack CRC matches region")
expect(ThreeUPack.readUInt32(body, 8) == UInt32(region.count), "pack length matches region")

let parsed = try! ThreeUPack.parsePack(body)
expect(parsed.kind == 0x64D2 && parsed.payload == region && parsed.crcMatches, "parsePack roundtrip")

expectThrows("parsePack rejects bad magic") {
    var bad = body
    bad[bad.startIndex] = 0x00
    _ = try ThreeUPack.parsePack(bad)
}
expectThrows("parsePack rejects truncation") {
    _ = try ThreeUPack.parsePack(Data(body.dropLast()))
}

// MARK: - Step 2 response

var responseRegion = Data()
var valueLE = UInt32(0x1234_5678).littleEndian
withUnsafeBytes(of: &valueLE) { responseRegion.append(contentsOf: $0) }
let grappa = Data((0..<84).map { UInt8($0) })
var grappaLengthLE = UInt32(grappa.count).littleEndian
withUnsafeBytes(of: &grappaLengthLE) { responseRegion.append(contentsOf: $0) }
responseRegion.append(grappa)
let response = ThreeUPack.makePack(region: responseRegion, kind: ThreeUPack.step2ResponseKind)
let step2 = try! ThreeUPack.parseStep2Response(response)
expect(step2.value == 0x1234_5678, "step2 value parsed")
expect(step2.grappa == grappa, "step2 grappa parsed")
expect(step2.crcMatches, "step2 CRC matches")

var errorResponse = Data([0x91, 0x78, 0x46, 0x35, 0xC9, 0x07])
errorResponse.append(contentsOf: [UInt8](repeating: 0, count: 6))
expectThrows("step2 error byte 0xc9 throws") {
    _ = try ThreeUPack.parseStep2Response(errorResponse)
}
expectThrows("step2 wrong kind throws") {
    _ = try ThreeUPack.parseStep2Response(ThreeUPack.makePack(region: responseRegion, kind: 0x64CC))
}

// MARK: - ATC framing

let frameA = try! AtcFraming.encode(command: "Capabilities", session: 0, params: ["X": 1])
let frameB = try! AtcFraming.encode(command: "RequestingSync", session: 1,
                                   params: ["HostInfo": ["Version": "12.6.0.100"]])

// Feed one frame byte by byte.
var pending = Data()
var extracted: [String: Any]?
for byte in frameA {
    pending.append(byte)
    switch AtcFraming.extract(from: &pending) {
    case .frame(let dict):
        extracted = dict
    case .needMore:
        break
    case .invalid(let reason):
        failures += 1
        print("FAIL - unexpected invalid frame: \(reason)")
    }
}
expect(extracted?["Command"] as? String == "Capabilities", "byte-by-byte frame decodes")
expect(pending.isEmpty, "buffer consumed after frame decode")

// Two frames glued together.
var two = frameA
two.append(frameB)
switch AtcFraming.extract(from: &two) {
case .frame(let first):
    expect(first["Command"] as? String == "Capabilities", "first glued frame")
default:
    expect(false, "first glued frame")
}
switch AtcFraming.extract(from: &two) {
case .frame(let second):
    expect(second["Command"] as? String == "RequestingSync", "second glued frame")
default:
    expect(false, "second glued frame")
}
expect(two.isEmpty, "both glued frames consumed")

// Bad length.
var badFrame = Data([0xFF, 0xFF, 0xFF, 0xFF])
switch AtcFraming.extract(from: &badFrame) {
case .invalid:
    print("ok - oversized frame rejected")
default:
    failures += 1
    print("FAIL - oversized frame rejected")
}

// MARK: - Pairing file detection

let rpRecord: [String: Any] = ["private_key": Data([1]), "public_key": Data([2]), "identifier": "abc"]
let rpData = try! PropertyListSerialization.data(fromPropertyList: rpRecord, format: .binary, options: 0)
expect(PairingRecord.detectKind(data: rpData) == .rppairing, "rppairing record detected")

let lockdownKeys = ["WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
                    "HostID", "RootCertificate", "UDID", "EscrowBag",
                    "HostCertificate", "DeviceCertificate"]
let lockdownRecord = Dictionary(uniqueKeysWithValues: lockdownKeys.map { ($0, "x") })
let lockdownData = try! PropertyListSerialization.data(fromPropertyList: lockdownRecord,
                                                      format: .binary, options: 0)
expect(PairingRecord.detectKind(data: lockdownData) == .lockdown, "lockdown record detected")
expect(PairingRecord.detectKind(data: Data("not a plist".utf8)) == nil, "garbage rejected")

if failures == 0 {
    print("ALL TESTS PASSED")
    exit(0)
} else {
    print("\(failures) TEST(S) FAILED")
    exit(1)
}
