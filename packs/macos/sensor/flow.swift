// Activity with nothing chosen: where this run's sessions have got to, as a
// flow. Gathered, judged, flagged, reviewed, and what each review found, with
// what is still on its way and what went wrong beside them.

import SwiftUI

/// This run's sessions by where they are, from the watcher's status and the
/// entries since it started.
struct ActivityFlow: Equatable {
    let since: Date?
    let judged: Int
    /// Still being gathered, or with the judge.
    let underway: Int
    let flagged: Int
    let cleared: Int
    let alerts: Int
    let reviewing: Int
    let errored: Int

    var passed: Int { max(0, judged - flagged) }
    var sessions: Int { judged + underway }

    init(status: WatchStatus?, events: [FlaggedEntry]) {
        let since = status?.startedAt.flatMap(ISO8601DateFormatter.flexible)
        self.since = since
        judged = status?.checked ?? 0
        underway = (status?.grouping ?? 0) + (status?.judging ?? 0)
        flagged = status?.flagged ?? 0
        // what was flagged in this run, by what became of it
        let ours = events.filter { entry in
            guard let since, let at = ISO8601DateFormatter.flexible(entry.ts) else { return since == nil }
            return at >= since
        }
        let count = { (kinds: Set<FlaggedKind>) in ours.filter { kinds.contains($0.kind) }.count }
        cleared = count([.benign])
        alerts = count([.malicious, .unresolved])
        reviewing = count([.reviewing])
        errored = count([.failed, .unreviewed])
    }
}

private func grouped(_ n: Int) -> String {
    let f = NumberFormatter()
    f.numberStyle = .decimal
    return f.string(from: NSNumber(value: n)) ?? "\(n)"
}

struct FlowStage: View {
    @ObservedObject var store: TangentStore

    var body: some View {
        let flow = ActivityFlow(status: store.status, events: store.events)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Text(flow.since.map { "Sessions since \(since($0))" } ?? "Sessions")
                    .font(.system(size: 22, weight: .semibold))
                    .tracking(-0.35)
                    .foregroundColor(Theme.ink)
                if let rates {
                    Text(rates)
                        .font(.system(size: 13))
                        .foregroundColor(Theme.inkSecondary)
                        .padding(.top, 6)
                }
                FlowDiagram(flow: flow)
                    .padding(.top, 28)
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 30)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// What comes in and what is judged, a minute, once the watch has
    /// measured them.
    private var rates: String? {
        guard store.isAlive, let status = store.status, let records = status.recordsPerMinute else { return nil }
        let judged = status.judgedPerMinute.map { String(format: " · %.1f sessions judged a minute", $0) } ?? ""
        return "\(grouped(Int(records.rounded()))) records a minute\(judged)"
    }

    private func since(_ date: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale.current
        let today = Calendar.current.isDateInToday(date)
        f.dateFormat = DateFormatter.dateFormat(fromTemplate: today ? "jmm" : "EEE jmm", options: 0, locale: f.locale)
        return f.string(from: date)
    }
}

/// The flow drawn: a bar for each place a session can be, as tall as the
/// sessions there, and a band from each to where its sessions went next.
private struct FlowDiagram: View {
    let flow: ActivityFlow

    private struct Node {
        let name: String
        let count: Int
        let color: Color
        let column: Int
        /// The node its sessions came from, by its place in `nodes`.
        let from: Int?
    }

    /// Left to right, and top to bottom within a column: what goes on to
    /// the next column is at the top, and what ends is under it.
    private var nodes: [Node] {
        [
            Node(name: "Sessions", count: flow.sessions, color: Theme.inkSecondary, column: 0, from: nil),
            Node(name: "Judged", count: flow.judged, color: Theme.inkSecondary, column: 1, from: 0),
            Node(name: "In progress", count: flow.underway, color: Theme.inkTertiary, column: 1, from: 0),
            Node(name: "Flagged", count: flow.flagged, color: Theme.amber, column: 2, from: 1),
            Node(name: "Passed", count: flow.passed, color: Theme.emerald, column: 2, from: 1),
            Node(name: "Alerts", count: flow.alerts, color: Theme.crimson, column: 3, from: 3),
            Node(name: "Errored", count: flow.errored, color: Theme.amber, column: 3, from: 3),
            Node(name: "In review", count: flow.reviewing, color: Theme.inkSecondary, column: 3, from: 3),
            Node(name: "Cleared", count: flow.cleared, color: Theme.emerald, column: 3, from: 3),
        ]
    }

    private static let columns = 4
    private static let bar: CGFloat = 8
    /// Room for a node's count and name beside its bar.
    private static let label: CGFloat = 92
    /// A node's bar and its two lines of text need this much, however few
    /// its sessions.
    private static let slot: CGFloat = 36
    private static let gap: CGFloat = 12
    private static let tall: CGFloat = 250

    /// Where each node's bar is: its top and its height, within the
    /// diagram's height. A bar is as tall as the root of its count, so a
    /// few flagged sessions are not lost beside thousands that passed, and
    /// every bar is to one scale: the fullest column is `tall`.
    private func bars(_ nodes: [Node]) -> (bars: [(y: CGFloat, height: CGFloat)], height: CGFloat) {
        let weight = { (i: Int) in CGFloat(Double(nodes[i].count).squareRoot()) }
        let column = { (c: Int) in nodes.indices.filter { nodes[$0].column == c } }
        let scale = (0..<Self.columns).compactMap { c -> CGFloat? in
            let all = column(c).map(weight).reduce(0, +)
            return all > 0 ? (Self.tall - Self.gap * CGFloat(column(c).count - 1)) / all : nil
        }.min() ?? 0
        var out = Array(repeating: (y: CGFloat(0), height: CGFloat(0)), count: nodes.count)
        var deepest: CGFloat = 0
        for c in 0..<Self.columns {
            var y: CGFloat = 0
            for i in column(c) {
                let height = nodes[i].count == 0 ? 3 : max(6, scale * weight(i))
                let slot = max(height, Self.slot)
                out[i] = (y: y + (slot - height) / 2, height: height)
                y += slot + Self.gap
            }
            deepest = max(deepest, y - Self.gap)
        }
        return (out, deepest)
    }

    var body: some View {
        let nodes = self.nodes
        let laid = bars(nodes)
        GeometryReader { geo in
            let step = (geo.size.width - Self.label - Self.bar) / CGFloat(Self.columns - 1)
            let x = { (column: Int) in CGFloat(column) * step }
            ZStack(alignment: .topLeading) {
                // the bands, under the bars
                ForEach(nodes.indices, id: \.self) { i in
                    if let from = nodes[i].from {
                        band(
                            from: CGRect(x: x(nodes[from].column) + Self.bar, y: share(of: i, in: nodes, laid.bars).y, width: 0, height: share(of: i, in: nodes, laid.bars).height),
                            to: CGRect(x: x(nodes[i].column), y: laid.bars[i].y, width: 0, height: laid.bars[i].height)
                        )
                        .fill(nodes[i].color.opacity(nodes[i].count == 0 ? 0.07 : 0.20))
                    }
                }
                ForEach(nodes.indices, id: \.self) { i in
                    let bar = laid.bars[i]
                    RoundedRectangle(cornerRadius: 2)
                        .fill(nodes[i].color.opacity(nodes[i].count == 0 ? 0.35 : 1))
                        .frame(width: Self.bar, height: bar.height)
                        .offset(x: x(nodes[i].column), y: bar.y)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(grouped(nodes[i].count))
                            .font(.system(size: 14, weight: .semibold).monospacedDigit())
                            .foregroundColor(nodes[i].count == 0 ? Theme.inkTertiary : Theme.ink)
                        Text(nodes[i].name)
                            .font(.system(size: 11.5))
                            .foregroundColor(Theme.inkSecondary)
                            .lineLimit(1)
                    }
                    .fixedSize()
                    .frame(height: Self.slot, alignment: .center)
                    .offset(x: x(nodes[i].column) + Self.bar + 8, y: bar.y + bar.height / 2 - Self.slot / 2)
                }
            }
        }
        .frame(height: laid.height)
    }

    /// The part of its source's bar that node `i`'s band leaves from: the
    /// source's bar is shared out among what it goes on to, in their order,
    /// by the root of each one's count as the bars are.
    private func share(of i: Int, in nodes: [Node], _ bars: [(y: CGFloat, height: CGFloat)]) -> (y: CGFloat, height: CGFloat) {
        guard let from = nodes[i].from else { return (0, 0) }
        let siblings = nodes.indices.filter { nodes[$0].from == from }
        let weight = { (j: Int) in max(CGFloat(Double(nodes[j].count).squareRoot()), 0.0001) }
        let all = siblings.map(weight).reduce(0, +)
        let before = siblings.prefix { $0 != i }.map(weight).reduce(0, +)
        let source = bars[from]
        return (source.y + source.height * before / all, source.height * weight(i) / all)
    }

    /// A band from one bar's edge to another's, curving between them.
    private func band(from: CGRect, to: CGRect) -> Path {
        var path = Path()
        let mid = (from.minX + to.minX) / 2
        path.move(to: CGPoint(x: from.minX, y: from.minY))
        path.addCurve(
            to: CGPoint(x: to.minX, y: to.minY),
            control1: CGPoint(x: mid, y: from.minY),
            control2: CGPoint(x: mid, y: to.minY)
        )
        path.addLine(to: CGPoint(x: to.minX, y: to.maxY))
        path.addCurve(
            to: CGPoint(x: from.minX, y: from.maxY),
            control1: CGPoint(x: mid, y: to.maxY),
            control2: CGPoint(x: mid, y: from.maxY)
        )
        path.closeSubpath()
        return path
    }
}
