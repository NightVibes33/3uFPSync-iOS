import SwiftUI

// Design direction: a quiet field instrument.
// Deep graphite system surfaces, one teal signal accent and one amber caution
// accent, monospaced telemetry values, and a single rich moment — the hero
// status ring. Content sits on solid panels; Liquid Glass is reserved for the
// system controls (primary action, toolbars, sheets), never for content.
// Signature detail: the step list is a five-node signal path with numbered
// nodes and a connector that lights up as each step passes.

enum Theme {
    static let accent = Color(red: 0.00, green: 0.58, blue: 0.52)
    static let amber = Color(red: 0.95, green: 0.62, blue: 0.16)
    static let danger = Color(red: 0.88, green: 0.30, blue: 0.27)

    static let cardRadius: CGFloat = 22
    static let rowRadius: CGFloat = 14

    static let panel = Color(uiColor: .secondarySystemGroupedBackground)
    static let field = Color(uiColor: .tertiarySystemGroupedBackground)
    static let hairline = Color.primary.opacity(0.07)
}

/// Press feedback for custom buttons: instant dim + slight scale on touch-down,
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

/// Atmospheric backdrop: system grouped background with two very low-opacity
/// radial accents. Keeps content crisp in both light and dark mode.
struct LabBackground: View {
    var body: some View {
        ZStack {
            Color(uiColor: .systemGroupedBackground)
            RadialGradient(colors: [Theme.accent.opacity(0.16), .clear],
                           center: .topTrailing, startRadius: 24, endRadius: 460)
            RadialGradient(colors: [Theme.amber.opacity(0.08), .clear],
                           center: .bottomLeading, startRadius: 12, endRadius: 380)
        }
        .ignoresSafeArea()
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.panel,
                        in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Theme.hairline, lineWidth: 1)
            }
    }
}

/// Small uppercase-style section label above a group.
struct SectionLabel: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .tracking(1.1)
            .foregroundStyle(.secondary)
    }
}

/// 36 pt continuous-corner icon tile, like Settings row icons.
struct IconTile: View {
    let symbol: String
    var tint: Color = Theme.accent
    var body: some View {
        Image(systemName: symbol)
            .font(.body.weight(.semibold))
            .foregroundStyle(tint)
            .frame(width: 36, height: 36)
            .background(tint.opacity(0.14),
                        in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

/// Compact status chip: symbol + short word, so state never relies on color alone.
struct StatusChip: View {
    let text: String
    let symbol: String
    let tint: Color
    var body: some View {
        Label(text, systemImage: symbol)
            .font(.caption.weight(.semibold))
            .foregroundStyle(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(tint.opacity(0.13), in: Capsule())
    }
}
