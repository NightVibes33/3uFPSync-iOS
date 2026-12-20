import ActivityKit
import Foundation

/// Live Activity shown while wireless pairing is in flight, so the PIN stays
/// visible on the Dynamic Island / Lock Screen while the user is in
/// Settings → Privacy & Security → Developer Mode confirming the pair.
/// Shared by the app and the widget extension.
struct PairingActivityAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        /// "等待设备连接" before the PIN exists, the 6-digit PIN after.
        var pin: String?
        var status: String
    }

    var hostName: String
    /// Localized in the app process so the activity follows the in-app
    /// language override, which the widget extension cannot read.
    var title: String
}
