import ActivityKit
import SwiftUI
import WidgetKit

@main
struct FPSyncWidgets: WidgetBundle {
    var body: some Widget {
        PairingLiveActivity()
    }
}

/// Dynamic Island / Lock Screen face for wireless pairing: the PIN, big,
/// because the user reads it while standing in Settings.
struct PairingLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: PairingActivityAttributes.self) { context in
            HStack(spacing: 12) {
                Image(systemName: "wifi")
                    .font(.title3)
                    .foregroundStyle(Color(red: 0.0, green: 0.55, blue: 0.50))
                VStack(alignment: .leading, spacing: 2) {
                    Text("\(context.attributes.title) · \(context.attributes.hostName)")
                        .font(.subheadline.weight(.semibold))
                    Text(context.state.status)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if let pin = context.state.pin {
                    Text(pin)
                        .font(.title2.weight(.bold).monospacedDigit())
                }
            }
            .padding(16)
            .activityBackgroundTint(Color(.systemBackground))
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label(context.attributes.title, systemImage: "wifi")
                        .font(.subheadline.weight(.semibold))
                }
                DynamicIslandExpandedRegion(.trailing) {
                    if let pin = context.state.pin {
                        Text(pin)
                            .font(.title3.weight(.bold).monospacedDigit())
                    }
                }
                DynamicIslandExpandedRegion(.bottom) {
                    Text(context.state.status)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } compactLeading: {
                Image(systemName: "wifi")
            } compactTrailing: {
                if let pin = context.state.pin {
                    Text(pin).font(.footnote.weight(.bold).monospacedDigit())
                }
            } minimal: {
                Image(systemName: "wifi")
            }
        }
    }
}
