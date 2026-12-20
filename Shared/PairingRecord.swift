import Foundation

enum PairingKind: String {
    case rppairing = "远程配对"
    case lockdown = "传统配对"

    /// Localized display name; `rawValue` stays the zh-Hans source string.
    var displayName: String {
        switch self {
        case .rppairing: return L("远程配对")
        case .lockdown: return L("传统配对")
        }
    }
}

/// Recognises pairing files from their plist keys. Kept Foundation-only so it
/// can be exercised by the protocol tests without the device FFI.
enum PairingRecord {
    static func detectKind(data: Data) -> PairingKind? {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dict = plist as? [String: Any] else { return nil }
        if dict["private_key"] != nil, dict["public_key"] != nil, dict["identifier"] != nil {
            return .rppairing
        }
        let lockdownKeys = ["WiFiMACAddress", "SystemBUID", "RootPrivateKey", "HostPrivateKey",
                            "HostID", "RootCertificate", "UDID", "EscrowBag",
                            "HostCertificate", "DeviceCertificate"]
        if lockdownKeys.allSatisfy({ dict[$0] != nil }) { return .lockdown }
        return nil
    }
}
