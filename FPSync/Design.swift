import SwiftUI

// Design direction (native-ios-design / ios-ui-craft / unslop):
// a quiet lab instrument. Graphite neutrals from the system, one teal accent,
// one amber secondary used only in the icon and the hero ring. The single
// rich moment is the hero status ring; everything else stays calm.
// Signature detail: the step list is a connected line of dots, like a
// signal path being traced from pairing file to ATC.

enum Theme {
    static let accent = Color(red: 0.0, green: 0.55, blue: 0.50)
    static let amber = Color(red: 0.96, green: 0.65, blue: 0.14)
    static let cardRadius: CGFloat = 20
    static let rowRadius: CGFloat = 14
}

/// Press feedback for every button: instant dim + slight scale on touch-down,
/// Apple spring, no haptics. Reduce Motion keeps only the dim.
struct PressableStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .opacity(configuration.isPressed ? 0.72 : 1)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.97 : 1)
            .animation(.spring(duration: 0.15, bounce: 0), value: configuration.isPressed)
    }
}

extension View {
    /// Whole-frame tap target for rows and cards (HStack + Spacer rows
    /// otherwise only hit-test their rendered content).
    func wholeFrameTappable() -> some View {
        frame(maxWidth: .infinity, alignment: .leading)
            .contentShape(Rectangle())
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(.secondarySystemGroupedBackground),
                        in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
    }
}
