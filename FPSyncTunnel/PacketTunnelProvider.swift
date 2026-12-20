import Darwin
import Foundation
import NetworkExtension

/// Built-in loopback tunnel.
///
/// Routes only the peer address (default 10.7.0.1/32) into the utun whose own
/// address is 10.7.1.1/32, then swaps source and destination on every IPv4
/// packet it reads back. A connection to 10.7.0.1 therefore lands on this
/// device itself (lockdown 62078 / ATC shim), replacing the external
/// LocalDevVPN-style loopback app.
final class PacketTunnelProvider: NEPacketTunnelProvider {
    private func parseCIDR(_ value: String, defaultPrefix: Int) -> (ip: String, mask: String)? {
        let parts = value.split(separator: "/", maxSplits: 1).map(String.init)
        let ip = parts.first ?? value
        let prefix = parts.count > 1 ? (Int(parts[1]) ?? defaultPrefix) : defaultPrefix
        guard let address = ipv4ToUInt32(ip), prefix >= 0, prefix <= 32 else { return nil }
        let maskBits: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << UInt32(32 - prefix)
        return (ip, uint32ToIPv4(maskBits))
    }

    private func ipv4ToUInt32(_ ip: String) -> UInt32? {
        var addr = in_addr()
        guard inet_pton(AF_INET, ip, &addr) == 1 else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    private func uint32ToIPv4(_ value: UInt32) -> String {
        var addr = in_addr(s_addr: value.bigEndian)
        var buffer = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &addr, &buffer, socklen_t(buffer.count))
        return String(cString: buffer)
    }

    override func startTunnel(options: [String: NSObject]?,
                              completionHandler: @escaping (Error?) -> Void) {
        let providerConfiguration =
            (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let ifaceValue = options?[TunnelConstants.ifaceIPConfigurationKey] as? String
            ?? providerConfiguration?[TunnelConstants.ifaceIPConfigurationKey] as? String
            ?? TunnelConstants.defaultIfaceIP
        let peerValue = options?[TunnelConstants.peerIPConfigurationKey] as? String
            ?? providerConfiguration?[TunnelConstants.peerIPConfigurationKey] as? String
            ?? TunnelConstants.defaultPeerIP

        guard let iface = parseCIDR(ifaceValue, defaultPrefix: 32),
              let peer = parseCIDR(peerValue, defaultPrefix: 32) else {
            completionHandler(NativeLoopbackError.badAddress(ifaceValue, peerValue))
            return
        }

        let ipv4 = NEIPv4Settings(addresses: [iface.ip], subnetMasks: [iface.mask])
        ipv4.includedRoutes = [NEIPv4Route(destinationAddress: peer.ip, subnetMask: peer.mask)]
        ipv4.excludedRoutes = [.default()]

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: peer.ip)
        settings.ipv4Settings = ipv4
        settings.mtu = 1500

        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else {
                completionHandler(error)
                return
            }
            if let error {
                completionHandler(error)
                return
            }
            self.reflectPackets()
            completionHandler(nil)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                            completionHandler: @escaping () -> Void) {
        completionHandler()
    }

    /// Swap IPv4 source and destination in place, then write the packets back
    /// into the tun. Recurses on the packet flow until the tunnel stops.
    private func reflectPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            var modified = packets
            for index in modified.indices
            where protocols[index].int32Value == AF_INET && modified[index].count >= 20 {
                modified[index].withUnsafeMutableBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    let bytes = base.assumingMemoryBound(to: UInt8.self)
                    // IPv4 header: bytes 12..15 = source, 16..19 = destination.
                    for offset in 0..<4 {
                        let source = bytes[12 + offset]
                        bytes[12 + offset] = bytes[16 + offset]
                        bytes[16 + offset] = source
                    }
                }
            }
            self.packetFlow.writePackets(modified, withProtocols: protocols)
            self.reflectPackets()
        }
    }
}

enum NativeLoopbackError: LocalizedError {
    case badAddress(String, String)

    var errorDescription: String? {
        switch self {
        case .badAddress(let iface, let peer):
            return String(format: L("回环地址无效：iface=%@ peer=%@"), String(iface), String(peer))
        }
    }
}
