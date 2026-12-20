import Foundation

/// Constants shared by the app and the embedded loopback tunnel extension.
/// The tunnel reflects packets sent to `10.7.0.1` back to this device's own
/// `10.7.1.1`, so lockdown/ATC on 10.7.0.1 behaves as if an external loopback
/// VPN (LocalDevVPN, StikDebug, …) were running.
enum TunnelConstants {
    static let ifaceIPConfigurationKey = "TunnelIfaceIP"
    static let peerIPConfigurationKey = "TunnelPeerIP"

    static let defaultIfaceIP = "10.7.1.1/32"
    static let defaultPeerIP = "10.7.0.1/32"

    /// Fallback provider bundle id when the embedded extension bundle cannot be
    /// resolved (it is normally read from PlugIns/FPSyncTunnel.appex).
    static let providerBundleID = "com.sociart.fpsync.tunnel"
    static let extensionBundleName = "FPSyncTunnel.appex"
    static var configurationName: String { L("3uFPSync-iOS 内置回环") }
}
