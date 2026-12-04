// howitworks.swift: what Tangent does, shown and not only said, on the page
// of the first run that comes once macOS has let it watch (onboarding.swift).
//
// Two things, on one made-up program: what Tangent sees of a program, laid
// out as a program's own page lays it out (report.swift), and then a model
// reading that and flagging it, with the notification that follows. It plays
// by itself and starts again; with Reduce Motion on it is shown as it ends.
//
// The program is nobody's: a script a package manager ran, a key and a
// credentials file it had no business with, and an address from the range
// kept for examples (RFC 5737), which is no real server's.

import AppKit
import SwiftUI

/// One thing the made-up program did, as a row of its page.
private struct Deed: Identifiable {
    let id: Int
    /// What kind of thing: what heads the row, and its symbol.
    let kind: String
    let symbol: String
    let what: String
    /// Whether it is one of the things the model flags.
    let flagged: Bool
}

private let deeds: [Deed] = [
    Deed(id: 0, kind: "Ran", symbol: "terminal", what: "sh, curl", flagged: false),
    Deed(id: 1, kind: "Opened", symbol: "key.fill", what: "~/.ssh/id_ed25519", flagged: true),
    Deed(id: 2, kind: "Opened", symbol: "key.fill", what: "~/.aws/credentials", flagged: true),
    Deed(id: 3, kind: "Connected to", symbol: "network", what: "registry.npmjs.org", flagged: false),
    Deed(id: 4, kind: "Connected to", symbol: "network", what: "203.0.113.47", flagged: true),
]

/// Where the showing has got to. Each is everything before it, and itself.
private enum Beat: Int, Comparable {
    /// The program's name, and nothing it did yet.
    case named
    /// Its deeds, one at a time (`shown` says how many).
    case seen
    /// The model reading them.
    case read
    /// What it flagged, and why.
    case flagged
    /// The notification.
    case told

    static func < (a: Beat, b: Beat) -> Bool { a.rawValue < b.rawValue }
}

/// The two things Tangent does, each said as it is shown, over the made-up
/// program's page.
struct HowItWorks: View {
    @Environment(\.accessibilityReduceMotion) private var still
    @State private var beat: Beat = .named
    /// How many of the deeds are on the page.
    @State private var shown = 0
    /// How far down the page the model has read, from 0 to 1.
    @State private var reading: CGFloat = 0

    var body: some View {
        VStack(spacing: 18) {
            VStack(alignment: .leading, spacing: 8) {
                said(1, "Tangent watches what every program runs, opens and connects to.", now: beat < .read)
                said(2, "A model reads each one, and tells you when it looks like a break-in.", now: beat >= .read)
            }
            .frame(width: 520, alignment: .leading)

            page
                .overlay(alignment: .topTrailing) {
                    if beat >= .told {
                        notice
                            .offset(x: 26, y: -16)
                            .transition(.move(edge: .trailing).combined(with: .opacity))
                    }
                }
        }
        .task(id: still) { await play() }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(
            "Tangent watches what every program runs, opens and connects to. A model reads each one, and tells you when it looks like a break-in. In this example a script run by npm opens an SSH key and AWS credentials and connects to an unknown server, and is flagged."
        )
    }

    /// One of the two things said, bright while it is the one being shown.
    private func said(_ number: Int, _ text: String, now: Bool) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("\(number)")
                .font(.system(size: 12, weight: .bold, design: .rounded))
                .foregroundColor(now ? Theme.primaryBtnFg : Theme.inkTertiary)
                .frame(width: 20, height: 20)
                .background(now ? Theme.primaryBtnBg : Theme.surfaceHover)
                .clipShape(Circle())
            // one weight for both: a line that grew bolder as it took its turn
            // wrapped, and moved everything under it
            Text(text)
                .font(.system(size: 14, weight: .medium))
                .foregroundColor(now ? Theme.ink : Theme.inkTertiary)
                .lineLimit(1)
        }
    }

    // MARK: the made-up program's page

    private var page: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 3) {
                Text("node")
                    .font(.system(size: 19, weight: .bold))
                    .tracking(-0.3)
                    .foregroundColor(Theme.ink)
                Text("run by npm install")
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(Theme.inkSecondary)
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)
            .padding(.bottom, 12)

            Rectangle().fill(Theme.hairline).frame(height: 1)

            VStack(spacing: 4) {
                ForEach(deeds) { deed in
                    row(deed)
                        .opacity(deed.id < shown ? 1 : 0)
                        .offset(y: deed.id < shown ? 0 : 6)
                }
            }
            .padding(10)
            // the model reading: a band of light that goes down the page once
            .overlay {
                GeometryReader { room in
                    LinearGradient(
                        colors: [Theme.ink.opacity(0), Theme.ink.opacity(0.16), Theme.ink.opacity(0)],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    .frame(height: 54)
                    .offset(y: -54 + (room.size.height + 54) * reading)
                    .opacity(beat == .read ? 1 : 0)
                }
                .allowsHitTesting(false)
                .clipped()
            }

            // there from the start, unseen, so the page is one size throughout
            // and nothing jumps when the model has read it
            Group {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text("Flagged")
                        .font(.system(size: 11.5, weight: .bold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Theme.crimson)
                        .clipShape(Capsule())
                    Text("It read your SSH key and cloud credentials, then connected to a server no program here has used.")
                        .font(.system(size: 12.5))
                        .foregroundColor(Theme.ink)
                        .lineSpacing(2)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.crimson.opacity(0.07))
            }
            .opacity(beat >= .flagged ? 1 : 0)
        }
        .frame(width: 520)
        .background(Theme.surface)
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .stroke(beat >= .flagged ? Theme.crimson.opacity(0.45) : Theme.hairline, lineWidth: 1)
        )
    }

    private func row(_ deed: Deed) -> some View {
        let marked = deed.flagged && beat >= .flagged
        return HStack(spacing: 10) {
            Image(systemName: deed.symbol)
                .font(.system(size: 11.5, weight: .medium))
                .foregroundColor(marked ? Theme.crimson : Theme.inkSecondary)
                .frame(width: 18)
            Text(deed.kind)
                .font(.system(size: 12.5))
                .foregroundColor(marked ? Theme.crimson : Theme.inkSecondary)
                .frame(width: 92, alignment: .leading)
            Text(deed.what)
                .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                .foregroundColor(marked ? Theme.crimson : Theme.ink)
            Spacer(minLength: 0)
            if marked {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 11))
                    .foregroundColor(Theme.crimson)
                    .transition(.opacity)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(marked ? Theme.crimson.opacity(0.10) : Theme.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
    }

    /// The notification, as macOS shows one: over the corner of the page.
    private var notice: some View {
        HStack(spacing: 9) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .interpolation(.high)
                .frame(width: 30, height: 30)
            VStack(alignment: .leading, spacing: 1) {
                Text("Tangent")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(Theme.ink)
                Text("Malicious activity: node, run by npm install")
                    .font(.system(size: 11.5))
                    .foregroundColor(Theme.inkSecondary)
                    .lineLimit(1)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(Theme.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(Theme.hairlineStrong, lineWidth: 1)
        )
        .shadow(color: Color.black.opacity(0.16), radius: 12, x: 0, y: 5)
    }

    // MARK: the showing

    /// Plays it through and starts again, until the page is left. With
    /// Reduce Motion on, the end of it is shown and nothing moves.
    private func play() async {
        if still {
            shown = deeds.count
            reading = 1
            beat = .told
            return
        }
        while !Task.isCancelled {
            beat = .named
            shown = 0
            reading = 0
            await wait(0.7)
            beat = .seen
            for n in 1...deeds.count {
                withAnimation(.easeOut(duration: 0.3)) { shown = n }
                await wait(0.55)
            }
            await wait(1.1)
            withAnimation(.easeInOut(duration: 0.25)) { beat = .read }
            withAnimation(.easeInOut(duration: 1.3)) { reading = 1 }
            await wait(1.5)
            withAnimation(.easeOut(duration: 0.35)) { beat = .flagged }
            await wait(1.0)
            withAnimation(.spring(response: 0.45, dampingFraction: 0.82)) { beat = .told }
            await wait(4.2)
        }
    }

    private func wait(_ seconds: Double) async {
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
    }
}
