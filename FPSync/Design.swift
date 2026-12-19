import SwiftUI
import UIKit

// Design direction: an Apple-native installer for a technical utility.
// System grouped surfaces and semantic colors, one teal identity accent that
// adapts to Dark Mode and Increase Contrast, SF Symbols on Settings-style
// tiles, and monospaced digits for technical values. Content stays opaque;
// Liquid Glass is left to the system (tab bar, navigation bars, toolbars,
// sheets) plus the iOS 26 prominent/glass button styles, with a bordered
// fallback on older systems.

enum Theme {
    static let accent = adaptiveColor(
        light: (0.00, 0.45, 0.41),
        dark: (0.18, 0.83, 0.75),
        lightHighContrast: (0.00, 0.35, 0.32),
        darkHighContrast: (0.42, 0.95, 0.88)
    )
    static let success = adaptiveColor(
        light: (0.00, 0.46, 0.22),
        dark: (0.30, 0.85, 0.50),
        lightHighContrast: (0.00, 0.34, 0.16),
        darkHighContrast: (0.45, 0.95, 0.60)
    )
    static let warning = adaptiveColor(
        light: (0.58, 0.32, 0.00),
        dark: (1.00, 0.72, 0.30),
        lightHighContrast: (0.44, 0.24, 0.00),
        darkHighContrast: (1.00, 0.82, 0.48)
    )
    static let danger = adaptiveColor(
        light: (0.78, 0.16, 0.14),
        dark: (1.00, 0.45, 0.42),
        lightHighContrast: (0.62, 0.08, 0.07),
        darkHighContrast: (1.00, 0.62, 0.58)
    )

    static let card = Color(uiColor: .secondarySystemGroupedBackground)
    static let page = Color(uiColor: .systemGroupedBackground)
    static let field = Color(uiColor: .tertiarySystemGroupedBackground)
    static let hairline = Color(uiColor: .separator).opacity(0.55)

    static let cardRadius: CGFloat = 20
    static let fieldRadius: CGFloat = 14
    static let tileSide: CGFloat = 30

    private static func adaptiveColor(
        light: (CGFloat, CGFloat, CGFloat),
        dark: (CGFloat, CGFloat, CGFloat),
        lightHighContrast: (CGFloat, CGFloat, CGFloat),
        darkHighContrast: (CGFloat, CGFloat, CGFloat)
    ) -> Color {
        Color(uiColor: UIColor { traits in
            let isDark = traits.userInterfaceStyle == .dark
            let isHighContrast = traits.accessibilityContrast == .high
            let rgb: (CGFloat, CGFloat, CGFloat)
            switch (isDark, isHighContrast) {
            case (true, true): rgb = darkHighContrast
            case (true, false): rgb = dark
            case (false, true): rgb = lightHighContrast
            case (false, false): rgb = light
            }
            return UIColor(red: rgb.0, green: rgb.1, blue: rgb.2, alpha: 1)
        })
    }
}

// MARK: - Typography roles (system text styles only)

extension Font {
    static let appName = Font.title2.weight(.bold)
    static let cardTitle = Font.headline
    static let cardBody = Font.subheadline
    static let rowTitle = Font.body
    static let rowTitleMedium = Font.body.weight(.medium)
    static let rowDetail = Font.subheadline
    static let rowCaption = Font.footnote
    static let badge = Font.caption.weight(.semibold)
    static let buttonLabel = Font.headline
    static let technical = Font.body.monospacedDigit()
    static let technicalSmall = Font.footnote.monospaced()
    static let logLine = Font.footnote.monospaced()
    static let pinCode = Font.title2.weight(.bold).monospacedDigit()
    static let statusSymbol = Font.body.weight(.semibold)
}

// MARK: - Formatting helpers

func byteCountText(_ bytes: Int64) -> String {
    ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
}

func isValidIPv4Address(_ text: String) -> Bool {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    let parts = trimmed.split(separator: ".", omittingEmptySubsequences: false)
    guard parts.count == 4 else { return false }
    return parts.allSatisfy { part in
        guard !part.isEmpty,
              part.allSatisfy({ $0.isNumber }),
              let value = Int(part) else { return false }
        return value >= 0 && value <= 255
    }
}

// MARK: - Surfaces

/// Plain system grouped page background. No gradients or glows on content.
struct InstallerBackground: View {
    var body: some View {
        Theme.page.ignoresSafeArea()
    }
}

/// Opaque grouped panel used for installation cards.
struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: Theme.cardRadius, style: .continuous)
                    .strokeBorder(Theme.hairline, lineWidth: 1)
            }
    }
}

/// Small section label above a group of cards.
struct SectionLabel: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.rowCaption.weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 4)
            .accessibilityAddTraits(.isHeader)
    }
}

// MARK: - Building blocks

/// Settings-style 30 pt continuous-corner icon tile. Decorative next to a label.
struct IconTile: View {
    let symbol: String
    var tint: Color = Theme.accent
    var side: CGFloat = Theme.tileSide

    var body: some View {
        Image(systemName: symbol)
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(tint)
            .frame(width: side, height: side)
            .background(tint.opacity(0.14),
                        in: RoundedRectangle(cornerRadius: side * 0.24, style: .continuous))
            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
            .accessibilityHidden(true)
    }
}

/// Compact status chip: symbol + word, so state never relies on color alone.
struct StatusChip: View {
    let text: String
    let symbol: String
    let tint: Color

    var body: some View {
        Label(text, systemImage: symbol)
            .font(.badge)
            .foregroundStyle(tint)
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(tint.opacity(0.13), in: Capsule())
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityElement(children: .combine)
    }
}

/// Labeled technical value used inside cards.
struct DetailRow: View {
    let label: String
    let value: String
    var monospaced = false

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.rowCaption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(monospaced ? .technicalSmall : .rowDetail)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
                .textSelection(.enabled)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

/// Inline guidance or error panel. Tinted, readable, never color-only.
struct NoticePanel: View {
    let symbol: String
    let title: String
    let message: String
    var tint: Color = Theme.warning

    var body: some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: symbol)
                .font(.statusSymbol)
                .foregroundStyle(tint)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.cardTitle)
                    .foregroundStyle(.primary)
                Text(message)
                    .font(.cardBody)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(tint.opacity(0.10), in: RoundedRectangle(cornerRadius: 16, style: .continuous))
        .overlay {
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(tint.opacity(0.28), lineWidth: 1)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - Buttons

/// Primary full-width action. Uses the iOS 26 Liquid Glass prominent button on
/// new systems and the native bordered prominent button on iOS 17–25.
struct PrimaryActionButton: View {
    let title: String
    let systemImage: String
    var tint: Color = Theme.accent
    let action: () -> Void

    private var label: some View {
        Label(title, systemImage: systemImage)
            .font(.buttonLabel)
            .frame(maxWidth: .infinity, minHeight: 44)
            .contentShape(Rectangle())
    }

    var body: some View {
        Group {
            if #available(iOS 26.0, *) {
                Button(action: action) { label }
                    .buttonStyle(.glassProminent)
                    .tint(tint)
                    .controlSize(.large)
            } else {
                Button(action: action) { label }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                    .tint(tint)
            }
        }
    }
}

/// Secondary full-width action. Liquid Glass on iOS 26, bordered on older.
struct SecondaryActionButton: View {
    let title: String
    let systemImage: String
    var tint: Color = Theme.accent
    let action: () -> Void

    private var label: some View {
        Label(title, systemImage: systemImage)
            .font(.buttonLabel)
            .frame(maxWidth: .infinity, minHeight: 44)
            .contentShape(Rectangle())
    }

    var body: some View {
        Group {
            if #available(iOS 26.0, *) {
                Button(action: action) { label }
                    .buttonStyle(.glass)
                    .tint(tint)
                    .controlSize(.large)
            } else {
                Button(action: action) { label }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .tint(tint)
            }
        }
    }
}

// MARK: - Loopback state helpers

extension LoopbackTunnel {
    /// Semantic tint for the tunnel status; always paired with a symbol + text.
    var uiTint: Color {
        if isConnected { return Theme.success }
        if isBusy { return Theme.warning }
        if lastError != nil { return Theme.danger }
        return Color.secondary
    }

    /// Toggle binding that routes through `setEnabled(_:)`.
    var enabledBinding: Binding<Bool> {
        Binding(get: { self.isOn }, set: { self.setEnabled($0) })
    }
}
