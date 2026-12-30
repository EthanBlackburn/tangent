// Activity with nothing chosen: where the sessions of the last hour, day or
// week have got to, as a flow. Gathered, judged, passed or flagged, and what
// became of the flagged ones. Each part of the flow opens to the sessions in
// it. It is counted from what the watcher keeps on disk, so a restart loses
// none of it.

import SwiftUI

/// A session the judge has read, as `verdicts.ndjson` has it: what a list
/// shows of it, and where its record is in the file.
struct JudgedSession: Identifiable, Equatable {
    let id: String
    /// The session and its window, as an alert's entry names them.
    let key: String
    let ts: String
    let date: Date
    let entry: String
    /// What it is called in a list: the program that did the most in it,
    /// which says more than what launched it.
    let name: String
    let events: Int
    /// What the judge made of it: `pass`, `look` or `flag`. Of a session
    /// judged in parts, the gravest of them.
    let mark: String
    let assessment: String
    let offset: Int
    let length: Int

    var passed: Bool { mark == "pass" }
}

private let verdictsFile = "verdicts.ndjson"

/// The sessions judged since `since`, newest first. The file is written as
/// sessions are judged, so it is read back from its end and no further than
/// the first record well before `since`.
func loadJudged(in dir: String, since: Date, most: Int = 50_000) -> [JudgedSession] {
    let path = (dir as NSString).appendingPathComponent(verdictsFile)
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: path), options: .mappedIfSafe) else { return [] }
    var out: [JudgedSession] = []
    // a long session is judged in parts, each a record: they are one session
    var places: [String: Int] = [:]
    let gravity = ["pass": 0, "look": 1, "flag": 2]
    var end = data.count
    while end > 0, out.count < most {
        var stop = end
        if data[stop - 1] == 0x0A { stop -= 1 }
        guard stop > 0 else { break }
        let start = data[..<stop].lastIndex(of: 0x0A).map { $0 + 1 } ?? 0
        end = start
        guard let obj = (try? JSONSerialization.jsonObject(with: data[start..<stop])) as? [String: Any],
              let ts = obj["ts"] as? String,
              let date = ISO8601DateFormatter.flexible(ts)
        else { continue }
        // a session's time is when it began, and it is judged some while
        // after: an hour's margin before the search gives up
        if date < since.addingTimeInterval(-3600) { break }
        if date < since { continue }
        let session = obj["session"] as? [String: Any] ?? [:]
        let judge = obj["judge"] as? [String: Any] ?? [:]
        // a verdict that is the model's error is a session no model read:
        // not one it judged, and not one it passed
        if judge["error"] != nil { continue }
        let sid = session["id"] as? String ?? ""
        let window = session["window"] as? String ?? ""
        let entry = session["entry"] as? String ?? ""
        let programs = (obj["programs"] as? [[String: Any]] ?? []).compactMap { $0["program"] as? String }
        let most = programs.first { ($0 as NSString).lastPathComponent != "xpcproxy" } ?? programs.first ?? entry
        // an agent's turn is called by what was asked
        let asked = (obj["asked"] as? [[String: Any]])?.last
        let turn = asked.map { asked -> String in
            let prompt = (asked["prompt"] as? String ?? "").split(whereSeparator: \.isWhitespace).joined(separator: " ")
            return "\(agentName(asked["agent"] as? String ?? "")): \(prompt)"
        }
        let part = JudgedSession(
            id: "\(start)",
            key: "\(sid)|\(window)",
            ts: ts,
            date: date,
            entry: entry,
            name: turn ?? (most as NSString).lastPathComponent,
            events: session["events"] as? Int ?? 0,
            mark: judge["warrants_investigation"] as? String ?? "pass",
            assessment: judge["assessment"] as? String ?? "",
            offset: start,
            length: stop - start
        )
        if let at = places[part.key] {
            // the part that was marked gravest stands for the session
            if (gravity[part.mark] ?? 0) > (gravity[out[at].mark] ?? 0) { out[at] = part }
        } else {
            places[part.key] = out.count
            out.append(part)
        }
    }
    return out
}

/// A judged session's whole record: its summary, and what the judge said.
struct JudgedRecord {
    let summary: SessionSummary
    let assessment: String
    let why: String

    static func read(_ session: JudgedSession, in dir: String) -> JudgedRecord? {
        let path = (dir as NSString).appendingPathComponent(verdictsFile)
        guard let file = FileHandle(forReadingAtPath: path) else { return nil }
        defer { try? file.close() }
        guard (try? file.seek(toOffset: UInt64(session.offset))) != nil,
              let data = try? file.read(upToCount: session.length),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return nil }
        let judge = obj["judge"] as? [String: Any] ?? [:]
        return JudgedRecord(
            summary: SessionSummary.of(obj),
            assessment: judge["assessment"] as? String ?? "",
            why: judge["why"] as? String ?? ""
        )
    }
}

/// A part of the flow: a place a session can be.
enum FlowGroup: String, CaseIterable {
    case sessions = "Sessions"
    case judged = "Judged"
    case underway = "In progress"
    case flagged = "Flagged"
    case passed = "Passed"
    case alerts = "Alerts"
    case errored = "Errored"
    case reviewing = "In review"
    case cleared = "Cleared"
    case repeats = "Repeats"

    /// What the group is, for the head of its list.
    var explained: String {
        switch self {
        case .sessions: return "Every session the watcher gathered: judged, or still in progress."
        case .judged: return "Sessions the judge has read."
        case .underway: return "Sessions still being collected, or with the judge now."
        case .flagged: return "Sessions the judge marked for a closer look."
        case .passed: return "Sessions the judge read and found nothing in."
        case .alerts: return "Flagged sessions a review upheld, or could not settle."
        case .errored: return "Flagged sessions whose review failed, and sessions the judge could not be asked about."
        case .reviewing: return "Flagged sessions being reviewed now."
        case .cleared: return "Flagged sessions a review found to be ordinary work."
        case .repeats: return "Sessions flagged again within a turn that already had an alert. They joined that alert and raised no new one."
        }
    }
}

/// Reads the judged sessions of the range that is shown, and holds them.
final class FlowModel: ObservableObject {
    @Published var range: ReportRange = .day
    @Published private(set) var judged: [JudgedSession] = []
    @Published private(set) var loaded = false
    @Published var group: FlowGroup?
    private let dir: String
    private var asked = 0
    private var read: (range: ReportRange, at: Date)?

    init(dir: String) {
        self.dir = dir
    }

    var since: Date {
        let hours: Double = range == .hour ? 1 : (range == .day ? 24 : 24 * 7)
        return Date().addingTimeInterval(-hours * 3600)
    }

    /// Reads the file again, though not more often than every few seconds
    /// for one range: the watcher writes to it all the while.
    func load() {
        if let read, read.range == range, read.at.timeIntervalSinceNow > -10 { return }
        read = (range, Date())
        asked += 1
        let (mine, dir, since) = (asked, dir, since)
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let judged = loadJudged(in: dir, since: since)
            DispatchQueue.main.async {
                guard let self, mine == self.asked else { return }
                self.judged = judged
                self.loaded = true
            }
        }
    }
}

/// The range's sessions by where they are.
struct ActivityFlow {
    let judged: [JudgedSession]
    let entries: [FlaggedEntry]
    let underway: [UnderwaySession]
    /// Sessions in progress, the ones not named among them.
    let underwayCount: Int

    /// Where each flagged session with an alert ended up, by its key. A
    /// session judged in parts can have several alerts and a review of
    /// each, and is still one session, in one group: the gravest of what
    /// was made of it.
    private let outcome: [String: FlowGroup]

    /// The kinds of entry a group's sessions are listed by, the gravest
    /// group first.
    private static let kinds: [(group: FlowGroup, kinds: Set<FlaggedKind>)] = [
        (.alerts, [.malicious, .unresolved]),
        (.reviewing, [.reviewing]),
        (.errored, [.failed, .unreviewed]),
        (.cleared, [.benign]),
    ]

    init(judged: [JudgedSession], events: [FlaggedEntry], status: WatchStatus?, since: Date) {
        self.judged = judged
        let entries = events.filter { ISO8601DateFormatter.flexible($0.ts).map { $0 >= since } ?? false }
        self.entries = entries
        var outcome: [String: FlowGroup] = [:]
        // the gravest last, so that it is what a session is left with
        for (group, kinds) in Self.kinds.reversed() {
            for entry in entries where kinds.contains(entry.kind) { outcome[entry.sessionKey] = group }
        }
        self.outcome = outcome
        let alive = status?.isAlive ?? false
        underway = alive ? (status?.underway ?? []) : []
        underwayCount = alive ? (status?.grouping ?? 0) + (status?.judging ?? 0) : 0
    }

    func sessions(in group: FlowGroup) -> [JudgedSession] {
        switch group {
        case .sessions, .judged: return judged
        case .passed: return judged.filter(\.passed)
        case .flagged: return judged.filter { !$0.passed }
        case .repeats:
            let alerted = Set(entries.map(\.sessionKey))
            return judged.filter { !$0.passed && !alerted.contains($0.key) }
        default: return []
        }
    }

    /// A group's sessions, each by its newest entry of the group's kind:
    /// one row a session, so that the groups add up to the flagged.
    func entries(in group: FlowGroup) -> [FlaggedEntry] {
        guard let kinds = Self.kinds.first(where: { $0.group == group })?.kinds else { return [] }
        var listed = Set<String>()
        return entries.filter { entry in
            guard kinds.contains(entry.kind) else { return false }
            // an entry that names no session is its own
            if entry.sessionKey.isEmpty || entry.sessionKey == "|" { return true }
            return outcome[entry.sessionKey] == group && listed.insert(entry.sessionKey).inserted
        }
    }

    func count(_ group: FlowGroup) -> Int {
        switch group {
        case .sessions: return judged.count + underwayCount
        case .underway: return underwayCount
        case .judged, .passed, .flagged, .repeats: return sessions(in: group).count
        case .alerts, .errored, .reviewing, .cleared: return entries(in: group).count
        }
    }
}

private func grouped(_ n: Int) -> String {
    let f = NumberFormatter()
    f.numberStyle = .decimal
    return f.string(from: NSNumber(value: n)) ?? "\(n)"
}

struct FlowStage: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var model: FlowModel

    var body: some View {
        let flow = ActivityFlow(judged: model.judged, events: store.events, status: store.status, since: model.since)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                HStack(alignment: .firstTextBaseline) {
                    Text("Sessions")
                        .font(.system(size: 22, weight: .semibold))
                        .tracking(-0.35)
                        .foregroundColor(Theme.ink)
                    Spacer()
                    ranges
                }
                Text(rates ?? "The last \(model.range.label.lowercased()), from what the watcher keeps on this Mac.")
                    .font(.system(size: 13))
                    .foregroundColor(Theme.inkSecondary)
                    .padding(.top, 6)
                FlowDiagram(flow: flow, chosen: model.group) { group in
                    model.group = model.group == group ? nil : group
                }
                .padding(.top, 26)
                if let group = model.group {
                    FlowList(store: store, flow: flow, group: group)
                        .padding(.top, 26)
                } else {
                    Text("Click a bar or a band to see the sessions in it.")
                        .font(.system(size: 12))
                        .foregroundColor(Theme.inkTertiary)
                        .padding(.top, 22)
                }
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 30)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // read when shown, when the range changes, and as sessions are judged
        .task(id: "\(model.range.rawValue)|\(store.status?.checked ?? 0)") {
            model.load()
        }
    }

    private var ranges: some View {
        HStack(spacing: 2) {
            ForEach(ReportRange.allCases, id: \.self) { range in
                let chosen = model.range == range
                Button {
                    model.range = range
                } label: {
                    Text(range.label)
                        .font(.system(size: 11.5, weight: chosen ? .semibold : .regular))
                        .foregroundColor(chosen ? Theme.ink : Theme.inkSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(chosen ? Theme.selection : Color.clear)
                        .cornerRadius(6)
                }
                .buttonStyle(.plain)
                .clickable()
            }
        }
    }

    /// What comes in and what is judged, a minute, once the watch has
    /// measured them.
    private var rates: String? {
        guard store.isAlive, let status = store.status, let records = status.recordsPerMinute else { return nil }
        let judged = status.judgedPerMinute.map { String(format: " · %.1f sessions judged a minute", $0) } ?? ""
        return "The last \(model.range.label.lowercased()). Now: \(grouped(Int(records.rounded()))) records a minute\(judged)"
    }
}

/// The sessions in one part of the flow, the latest first.
private struct FlowList: View {
    @ObservedObject var store: TangentStore
    let flow: ActivityFlow
    let group: FlowGroup
    /// As many rows as are drawn: a day's passed sessions are thousands.
    private static let shown = 200

    var body: some View {
        let count = flow.count(group)
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(group.rawValue)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(Theme.ink)
                Text(grouped(count))
                    .font(.system(size: 13).monospacedDigit())
                    .foregroundColor(Theme.inkTertiary)
            }
            Text(group.explained)
                .font(.system(size: 12))
                .foregroundColor(Theme.inkSecondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 3)

            LazyVStack(alignment: .leading, spacing: 0) {
                if group == .underway || group == .sessions {
                    ForEach(flow.underway.prefix(Self.shown)) { session in
                        row(
                            dot: Theme.inkTertiary,
                            name: session.name,
                            note: session.stage == "judging" ? "With the judge" : "Collecting, \(session.events) event\(session.events == 1 ? "" : "s") so far",
                            time: clock(session.since)
                        ) { store.choose(session) }
                    }
                }
                ForEach(flow.sessions(in: group).prefix(Self.shown)) { session in
                    row(
                        dot: session.passed ? Theme.emerald : (session.mark == "flag" ? Theme.crimson : Theme.amber),
                        name: session.name,
                        note: session.assessment,
                        time: clock(session.ts)
                    ) { store.choose(session) }
                }
                ForEach(flow.entries(in: group).prefix(Self.shown)) { entry in
                    row(dot: entry.kind.dotColor, name: entry.title, note: entry.summary, time: clock(entry.ts)) {
                        store.open(entry)
                    }
                }
            }
            .padding(.top, 10)

            if count > Self.shown {
                Text("The latest \(Self.shown) of \(grouped(count)).")
                    .font(.system(size: 11.5))
                    .foregroundColor(Theme.inkTertiary)
                    .padding(.top, 8)
            } else if count == 0 {
                Text("None.")
                    .font(.system(size: 12))
                    .foregroundColor(Theme.inkTertiary)
                    .padding(.top, 4)
            }
        }
    }

    private func row(dot: Color, name: String, note: String, time: String, open: @escaping () -> Void) -> some View {
        FlowRow(dot: dot, name: name, note: note, time: time)
            .contentShape(Rectangle())
            .onTapGesture(perform: open)
    }
}

private struct FlowRow: View {
    let dot: Color
    let name: String
    let note: String
    let time: String
    @State private var hovered = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 9) {
            Circle()
                .fill(dot)
                .frame(width: 6, height: 6)
            VStack(alignment: .leading, spacing: 2) {
                Text(name.isEmpty ? "Unknown" : name)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(Theme.ink)
                    .lineLimit(1)
                if !note.isEmpty {
                    Text(note)
                        .font(.system(size: 11.5))
                        .foregroundColor(Theme.inkSecondary)
                        .lineLimit(2)
                }
            }
            Spacer(minLength: 10)
            Text(time)
                .font(.system(size: 11).monospacedDigit())
                .foregroundColor(Theme.inkTertiary)
                .fixedSize()
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(hovered ? Theme.selection.opacity(0.6) : Color.clear)
        .cornerRadius(6)
        .onHover { inside in
            if inside != hovered {
                hovered = inside
                if inside { NSCursor.pointingHand.push() } else { NSCursor.pop() }
            }
        }
        .onDisappear {
            if hovered { NSCursor.pop() }
        }
    }
}

/// A session the judge has read, opened from the flow: what the judge said
/// of it, and what it did.
struct JudgedStage: View {
    @ObservedObject var store: TangentStore
    let session: JudgedSession
    @State private var record: JudgedRecord?
    @State private var missing = false

    private var verdict: (String, Color) {
        switch session.mark {
        case "flag": return ("Flagged", Theme.crimson)
        case "look": return ("Flagged for a look", Theme.amber)
        default: return ("Passed", Theme.emerald)
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Button {
                    store.closeJudged()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 10, weight: .semibold))
                        Text("Sessions")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .foregroundColor(Theme.inkSecondary)
                }
                .buttonStyle(.plain)
                .clickable()
                .padding(.bottom, 16)

                HStack(spacing: 10) {
                    HStack(spacing: 6) {
                        Circle()
                            .fill(verdict.1)
                            .frame(width: 7, height: 7)
                        Text(verdict.0)
                            .font(.system(size: 12, weight: .semibold))
                            .foregroundColor(verdict.1)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(verdict.1.opacity(0.12))
                    .clipShape(Capsule())
                    Text(clock(session.ts))
                        .font(.system(size: 12).monospacedDigit())
                        .foregroundColor(Theme.inkTertiary)
                    Spacer()
                }

                let main = record?.summary.main
                Text(record?.summary.title ?? session.name)
                    .font(.system(size: 24, weight: .semibold))
                    .tracking(-0.4)
                    .foregroundColor(Theme.ink)
                    .textSelection(.enabled)
                    .padding(.top, 16)
                if let main {
                    Text(SessionContent.about(main, named: record?.summary.title != main.name))
                        .font(.system(size: 12.5))
                        .foregroundColor(Theme.inkSecondary)
                        .textSelection(.enabled)
                        .padding(.top, 5)
                }

                Rectangle()
                    .fill(Theme.hairline)
                    .frame(height: 1)
                    .padding(.vertical, 20)

                if let record {
                    Text("What the judge said")
                        .font(.system(size: 12.5, weight: .semibold))
                        .foregroundColor(Theme.inkSecondary)
                    Text([record.assessment, record.why].filter { !$0.isEmpty }.joined(separator: "\n\n"))
                        .font(.system(size: 13.5))
                        .foregroundColor(Theme.ink)
                        .lineSpacing(4)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 8)
                        .padding(.bottom, 24)
                    SessionContent(summary: record.summary)
                } else if missing {
                    Text("Its record is no longer in the watcher's file.")
                        .font(.system(size: 13))
                        .foregroundColor(Theme.inkSecondary)
                }
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 30)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .task(id: session.id) {
            let (session, dir) = (session, store.watchDir)
            let read = await Task.detached { JudgedRecord.read(session, in: dir) }.value
            record = read
            missing = read == nil
        }
    }
}

/// The flow drawn: a bar for each place a session can be, as tall as the
/// sessions there, and a band from each to where its sessions went next.
private struct FlowDiagram: View {
    let flow: ActivityFlow
    let chosen: FlowGroup?
    let choose: (FlowGroup) -> Void

    private struct Node {
        let group: FlowGroup
        let count: Int
        let color: Color
        let column: Int
        /// The node its sessions came from, by its place in `nodes`.
        let from: Int?
    }

    /// Left to right, and top to bottom within a column: what goes on to
    /// the next column is at the top, and what ends is under it.
    private var nodes: [Node] {
        let node = { (group: FlowGroup, color: Color, column: Int, from: Int?) in
            Node(group: group, count: flow.count(group), color: color, column: column, from: from)
        }
        return [
            node(.sessions, Theme.inkSecondary, 0, nil),
            node(.judged, Theme.inkSecondary, 1, 0),
            node(.underway, Theme.inkTertiary, 1, 0),
            node(.flagged, Theme.amber, 2, 1),
            node(.passed, Theme.emerald, 2, 1),
            node(.alerts, Theme.crimson, 3, 3),
            node(.errored, Theme.amber, 3, 3),
            node(.reviewing, Theme.inkSecondary, 3, 3),
            node(.cleared, Theme.emerald, 3, 3),
            node(.repeats, Theme.inkTertiary, 3, 3),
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

    /// The part of the flow the pointer is over.
    @State private var hovered: FlowGroup?

    /// Everything drawn for the nodes at one width: each one's band, bar
    /// and label, and so which of them a point is in.
    private struct Drawn {
        var bands: [Path?] = []
        var bars: [CGRect] = []
        var labels: [CGRect] = []

        /// The node drawn at `point`: its label, its bar, or the band that
        /// leads to it, the one drawn last where bands cross.
        func node(at point: CGPoint) -> Int? {
            if let i = labels.firstIndex(where: { $0.contains(point) }) { return i }
            if let i = bars.firstIndex(where: { $0.insetBy(dx: -4, dy: -3).contains(point) }) { return i }
            return bands.indices.reversed().first { bands[$0]?.contains(point) == true }
        }
    }

    private func drawn(_ nodes: [Node], _ laid: [(y: CGFloat, height: CGFloat)], width: CGFloat) -> Drawn {
        let step = (width - Self.label - Self.bar) / CGFloat(Self.columns - 1)
        let x = { (column: Int) in CGFloat(column) * step }
        var out = Drawn()
        for i in nodes.indices {
            let bar = CGRect(x: x(nodes[i].column), y: laid[i].y, width: Self.bar, height: laid[i].height)
            out.bars.append(bar)
            out.labels.append(CGRect(x: bar.maxX + 4, y: bar.midY - Self.slot / 2, width: Self.label - 8, height: Self.slot))
            out.bands.append(nodes[i].from.map { from in
                let leaves = share(of: i, in: nodes, laid)
                return band(
                    from: CGRect(x: x(nodes[from].column) + Self.bar, y: leaves.y, width: 0, height: leaves.height),
                    to: CGRect(x: bar.minX, y: bar.minY, width: 0, height: bar.height)
                )
            })
        }
        return out
    }

    var body: some View {
        let nodes = self.nodes
        let laid = bars(nodes)
        GeometryReader { geo in
            let drawn = drawn(nodes, laid.bars, width: geo.size.width)
            ZStack(alignment: .topLeading) {
                // the bands, under the bars
                ForEach(nodes.indices, id: \.self) { i in
                    if let band = drawn.bands[i] {
                        let lit = chosen == nodes[i].group || hovered == nodes[i].group
                        band.fill(nodes[i].color.opacity(nodes[i].count == 0 ? (lit ? 0.16 : 0.07) : (lit ? 0.36 : 0.20)))
                    }
                }
                ForEach(nodes.indices, id: \.self) { i in
                    let bar = drawn.bars[i]
                    RoundedRectangle(cornerRadius: 2)
                        .fill(nodes[i].color.opacity(nodes[i].count == 0 ? 0.35 : 1))
                        .frame(width: bar.width, height: bar.height)
                        .offset(x: bar.minX, y: bar.minY)
                    NodeLabel(
                        count: grouped(nodes[i].count),
                        name: nodes[i].group.rawValue,
                        empty: nodes[i].count == 0,
                        picked: chosen == nodes[i].group,
                        hovered: hovered == nodes[i].group
                    )
                    .frame(height: Self.slot, alignment: .center)
                    .offset(x: drawn.labels[i].minX, y: drawn.labels[i].minY)
                }
            }
            .frame(width: geo.size.width, height: laid.height, alignment: .topLeading)
            // the drawing is what is clicked: a bar, its band or its label
            .contentShape(Rectangle())
            .onContinuousHover { phase in
                switch phase {
                case .active(let point): hover(over: drawn.node(at: point).map { nodes[$0].group })
                case .ended: hover(over: nil)
                }
            }
            .onTapGesture(coordinateSpace: .local) { point in
                if let i = drawn.node(at: point) { choose(nodes[i].group) }
            }
        }
        .frame(height: laid.height)
        .onDisappear { hover(over: nil) }
    }

    /// The pointer is a hand over a part of the flow, and that part is lit.
    private func hover(over group: FlowGroup?) {
        guard group != hovered else { return }
        if (group == nil) != (hovered == nil) {
            if group != nil { NSCursor.pointingHand.push() } else { NSCursor.pop() }
        }
        hovered = group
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

/// A node's count and name, beside its bar.
private struct NodeLabel: View {
    let count: String
    let name: String
    let empty: Bool
    let picked: Bool
    let hovered: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text(count)
                .font(.system(size: 14, weight: .semibold).monospacedDigit())
                .foregroundColor(empty ? Theme.inkTertiary : Theme.ink)
            Text(name)
                .font(.system(size: 11.5, weight: picked ? .semibold : .regular))
                .foregroundColor(picked || hovered ? Theme.ink : Theme.inkSecondary)
                .lineLimit(1)
        }
        .fixedSize()
        .padding(.horizontal, 5)
        .padding(.vertical, 2)
        .background(picked ? Theme.selection : (hovered ? Theme.selection.opacity(0.5) : Color.clear))
        .cornerRadius(5)
    }
}
