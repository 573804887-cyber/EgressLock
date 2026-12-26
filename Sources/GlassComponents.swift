import AppKit
import SwiftUI

/// Style 2 · Dark Obsidian Hardware Glass design tokens & reusable primitives.
enum ObsidianTheme {
    static let canvasTop = Color(red: 0.082, green: 0.102, blue: 0.137)       // #151A23
    static let canvasBottom = Color(red: 0.043, green: 0.055, blue: 0.078)    // #0B0E14
    static let surfaceGlass = Color.white.opacity(0.055)
    static let surfaceElevated = Color.white.opacity(0.085)
    static let hairline = Color.white.opacity(0.09)
    static let inkPrimary = Color(red: 0.96, green: 0.975, blue: 0.99)        // #F5F9FC
    static let inkSecondary = Color.white.opacity(0.62)
    static let inkMuted = Color.white.opacity(0.42)

    static let teal = Color(red: 0.176, green: 0.831, blue: 0.749)            // #2DD4BF
    static let emerald = Color(red: 0.204, green: 0.827, blue: 0.600)         // #34D399
    static let red = Color(red: 0.973, green: 0.318, blue: 0.318)             // #F85151
    static let amber = Color(red: 0.984, green: 0.749, blue: 0.141)           // #FBBF24
    static let sky = Color(red: 0.380, green: 0.690, blue: 0.988)             // #61B0FC

    static func accent(for level: ProtectionLevel) -> Color {
        switch level {
        case .protected, .readyToLaunch: return teal
        case .unmanagedAlert: return red
        case .failClosedLocked: return amber
        case .needsNode, .needsDaemon: return sky
        case .degraded: return amber
        }
    }
}

/// Top ambient radial glow halo matching Apple hardware glass surfaces.
struct AmbientAuraBackdrop: View {
    let tint: Color

    var body: some View {
        ZStack(alignment: .top) {
            LinearGradient(
                colors: [ObsidianTheme.canvasTop, ObsidianTheme.canvasBottom],
                startPoint: .top,
                endPoint: .bottom
            )
            RadialGradient(
                colors: [tint.opacity(0.30), tint.opacity(0.08), Color.clear],
                center: UnitPoint(x: 0.5, y: 0.0),
                startRadius: 6,
                endRadius: 230
            )
            .frame(height: 250)
            .allowsHitTesting(false)
        }
        .ignoresSafeArea()
    }
}

/// Ultra-thin glowing signal beam indicating active kernel-confined tunnel flow.
struct SignalBeamTrack: View {
    let tint: Color
    let active: Bool
    let staticMode: Bool
    @State private var phase: CGFloat = -0.35

    var body: some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(Color.white.opacity(0.09))
                if active {
                    let beamWidth = max(72, geo.size.width * 0.36)
                    Capsule()
                        .fill(
                            LinearGradient(
                                colors: [Color.clear, tint.opacity(0.95), Color.clear],
                                startPoint: .leading,
                                endPoint: .trailing
                            )
                        )
                        .frame(width: beamWidth)
                        .offset(x: staticMode ? geo.size.width * 0.28 : phase * geo.size.width)
                }
            }
        }
        .frame(height: 3.5)
        .clipShape(Capsule())
        .onAppear {
            guard active && !staticMode else { return }
            withAnimation(.easeInOut(duration: 2.8).repeatForever(autoreverses: false)) {
                phase = 1.05
            }
        }
    }
}

/// Pure white high-contrast luminous capsule primary action button (Vision / Apple Hardware style).
struct LuminousCapsuleButtonStyle: ButtonStyle {
    var destructive: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 13, weight: .semibold))
            .foregroundColor(destructive ? .white : Color(red: 0.045, green: 0.055, blue: 0.08))
            .frame(maxWidth: .infinity)
            .padding(.vertical, 11)
            .padding(.horizontal, 16)
            .background(
                Capsule()
                    .fill(destructive ? Color(red: 0.86, green: 0.16, blue: 0.18) : Color(red: 0.965, green: 0.975, blue: 0.99))
                    .opacity(configuration.isPressed ? 0.84 : 1.0)
            )
            .scaleEffect(configuration.isPressed ? 0.988 : 1.0)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Subtle translucent dark-glass secondary capsule button.
struct GlassCapsuleButtonStyle: ButtonStyle {
    var tint: Color = ObsidianTheme.inkPrimary
    var highlighted: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(tint)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8.5)
            .padding(.horizontal, 10)
            .background(
                Capsule()
                    .fill(highlighted ? tint.opacity(0.16) : ObsidianTheme.surfaceElevated)
                    .opacity(configuration.isPressed ? 0.65 : 1.0)
            )
            .overlay(
                Capsule()
                    .strokeBorder(highlighted ? tint.opacity(0.40) : ObsidianTheme.hairline, lineWidth: 0.75)
            )
            .scaleEffect(configuration.isPressed ? 0.98 : 1.0)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// Frameless key-value metric row for the minimal front face.
struct GlassMetricRow: View {
    let label: String
    let value: String
    var valueColor: Color = ObsidianTheme.inkPrimary
    var monospaced: Bool = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(label)
                .font(.system(size: 12.5))
                .foregroundColor(ObsidianTheme.inkSecondary)
            Spacer(minLength: 8)
            Text(value)
                .font(monospaced
                      ? .system(size: 12, weight: .semibold, design: .monospaced)
                      : .system(size: 12.5, weight: .medium))
                .foregroundColor(valueColor)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

/// Translucent glass container used inside secondary sheets (Node / Apps / Processes / Self-Test).
struct GlassSection<Content: View>: View {
    let title: String
    let icon: String
    var trailing: AnyView? = nil
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 6) {
                Image(systemName: icon)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(ObsidianTheme.teal)
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(ObsidianTheme.inkPrimary)
                Spacer()
                if let trailing { trailing }
            }
            content()
        }
        .padding(14)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(ObsidianTheme.surfaceGlass)
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(ObsidianTheme.hairline, lineWidth: 0.75)
        )
    }
}

/// Compact dark-glass sheet header with clean close button.
struct SheetTopBar: View {
    let title: String
    let subtitle: String
    let onClose: () -> Void

    var body: some View {
        HStack(alignment: .center, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 16, weight: .bold))
                    .foregroundColor(ObsidianTheme.inkPrimary)
                Text(subtitle)
                    .font(.system(size: 11.5))
                    .foregroundColor(ObsidianTheme.inkSecondary)
            }
            Spacer()
            Button(action: onClose) {
                Image(systemName: "xmark")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(ObsidianTheme.inkSecondary)
                    .frame(width: 26, height: 26)
                    .background(Circle().fill(ObsidianTheme.surfaceElevated))
            }
            .buttonStyle(.plain)
        }
        .padding(.bottom, 4)
    }
}
