import Foundation
import NetworkExtension

/// Drives the embedded loopback tunnel (`FPSyncTunnel.appex`).
///
/// The extension reflects 10.7.0.1 back to this device, so the probe's
/// lockdown/ATC steps can run without LocalDevVPN or any other external
/// loopback app. Saving the VPN configuration makes iOS ask for permission the
/// first time; signing must include the Network Extension entitlement.
@MainActor
final class LoopbackTunnel: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published private(set) var isPrepared = false
    @Published private(set) var lastError: String?

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    var isAvailable: Bool { extensionBundleURL != nil }
    var isConnected: Bool { status == .connected }
    var isBusy: Bool {
        status == .connecting || status == .reasserting || status == .disconnecting
    }
    var isOn: Bool {
        status == .connected || status == .connecting || status == .reasserting
    }

    var statusTitle: String {
        switch status {
        case .connected: return "已连接"
        case .connecting: return "正在连接"
        case .reasserting: return "正在重连"
        case .disconnecting: return "正在断开"
        case .disconnected: return "未开启"
        case .invalid: return isAvailable ? "未配置" : "没有扩展"
        @unknown default: return "未知"
        }
    }

    var statusSymbol: String {
        switch status {
        case .connected: return "checkmark.circle.fill"
        case .connecting, .reasserting: return "arrow.triangle.2.circlepath"
        case .disconnecting: return "minus.circle"
        case .disconnected: return "circle"
        case .invalid: return "exclamationmark.circle"
        @unknown default: return "circle"
        }
    }

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            Task { @MainActor in
                guard let self else { return }
                if let connection = note.object as? NEVPNConnection,
                   let manager = self.manager,
                   connection !== manager.connection {
                    return
                }
                self.status = self.manager?.connection.status ?? .invalid
            }
        }
    }

    private var extensionBundleURL: URL? {
        let url = Bundle.main.builtInPlugInsURL?
            .appendingPathComponent(TunnelConstants.extensionBundleName)
        guard let url, FileManager.default.fileExists(atPath: url.path) else { return nil }
        return url
    }

    private var providerBundleID: String {
        if let url = extensionBundleURL, let bundle = Bundle(url: url),
           let identifier = bundle.bundleIdentifier {
            return identifier
        }
        return TunnelConstants.providerBundleID
    }

    /// Pick up an existing VPN configuration without creating one.
    func refresh() {
        guard isAvailable else {
            status = .invalid
            return
        }
        Task { @MainActor in
            do {
                let all = try await NETunnelProviderManager.loadAllFromPreferences()
                let id = providerBundleID
                guard let found = all.first(where: {
                    ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
                }) else {
                    manager = nil
                    status = .invalid
                    isPrepared = false
                    return
                }
                manager = found
                isPrepared = true
                status = found.connection.status
            } catch {
                lastError = describe(error)
            }
        }
    }

    func setEnabled(_ enabled: Bool) {
        if enabled {
            start()
        } else {
            stop()
        }
    }

    func start() {
        guard isAvailable, !isBusy, status != .connected else { return }
        lastError = nil
        Task { @MainActor in
            do {
                let manager = try await configuredManager()
                if manager.connection.status == .connected { return }
                try manager.connection.startVPNTunnel()
            } catch {
                lastError = describe(error)
                status = manager?.connection.status ?? .invalid
            }
        }
    }

    func stop() {
        lastError = nil
        manager?.connection.stopVPNTunnel()
        if manager == nil { status = .disconnected }
    }

    private func configuredManager() async throws -> NETunnelProviderManager {
        let id = providerBundleID
        let all = try await NETunnelProviderManager.loadAllFromPreferences()
        let manager = all.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == id
        }) ?? NETunnelProviderManager()

        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = id
        proto.serverAddress = "10.7.0.1"
        proto.providerConfiguration = [
            TunnelConstants.ifaceIPConfigurationKey: TunnelConstants.defaultIfaceIP,
            TunnelConstants.peerIPConfigurationKey: TunnelConstants.defaultPeerIP,
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = TunnelConstants.configurationName
        manager.isEnabled = true

        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        self.manager = manager
        isPrepared = true
        status = manager.connection.status
        return manager
    }

    private func describe(_ error: Error) -> String {
        let ns = error as NSError
        if ns.domain == NEVPNErrorDomain {
            switch ns.code {
            case NEVPNError.configurationDisabled.rawValue:
                return "VPN 配置被系统停用，先关掉其他 VPN 再试"
            case NEVPNError.configurationInvalid.rawValue:
                return "VPN 配置无效，重试会重新写入配置"
            case NEVPNError.configurationStale.rawValue:
                return "VPN 配置已过期，重试一次"
            case NEVPNError.connectionFailed.rawValue:
                return "隧道启动失败，确认签名包含 Network Extension 权限"
            default:
                return "VPN 错误（\(ns.code)）"
            }
        }
        return error.localizedDescription
    }
}
