// drill.swift: a drill, run from the app. `tangent simulate` runs an attack
// for real on this Mac, in a project made for it, for the watcher to catch.
// Here its owner is shown each step it will take and what it cannot do, and
// agrees in this window and not in a terminal. From then on it is Activity's:
// the drill's own page while it runs and until the judge flags it, and then
// its entry there, as any flagged session's is, with the review as it happens.
//
// The command does the asking's other half: `tangent simulate <attack>
// --json` prints its plan and runs nothing until `run` is written to it.

import AppKit
import SwiftUI

struct DrillStep: Equatable {
    let title: String
    let lines: [String]
}

/// What the judge made of a drill, from its record in verdicts.ndjson. A
/// verdict is not an alert: a session's flag is told once a turn, or once
/// an hour of a session with no turns, and Tangent's own, which a drill run
/// from the app is in, has none. A second drill in the hour is flagged and
/// raises nothing.
struct DrillVerdict: Equatable {
    /// `pass`, `look` or `flag`.
    let mark: String
    let assessment: String
    /// The session it ran in, as the watcher numbers it.
    let session: String

    var flagged: Bool { mark != "pass" }
}

/// The judge's verdict on the drill of `project`, once there is one: the
/// record of verdicts.ndjson that names the project, and the gravest of
/// them where a session was judged in parts. Read from the file's end,
/// which is where a drill just run is.
func drillVerdict(in dir: String, project: String) -> DrillVerdict? {
    guard !project.isEmpty,
          let file = FileHandle(forReadingAtPath: (dir as NSString).appendingPathComponent("verdicts.ndjson"))
    else { return nil }
    defer { try? file.close() }
    let size = (try? file.seekToEnd()) ?? 0
    let tail: UInt64 = 2 << 20
    try? file.seek(toOffset: size > tail ? size - tail : 0)
    guard let data = try? file.readToEnd() else { return nil }
    let named = Data(project.utf8)
    let gravity = ["pass": 0, "look": 1, "flag": 2]
    var found: DrillVerdict?
    for raw in data.split(separator: UInt8(ascii: "\n")) where raw.range(of: named) != nil {
        guard let obj = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any],
              let judge = obj["judge"] as? [String: Any],
              let assessment = judge["assessment"] as? String
        else { continue }
        let mark = judge["warrants_investigation"] as? String ?? "pass"
        if let found, (gravity[found.mark] ?? 0) > (gravity[mark] ?? 0) { continue }
        found = DrillVerdict(
            mark: mark,
            assessment: assessment.trimmingCharacters(in: .whitespacesAndNewlines),
            session: (obj["session"] as? [String: Any])?["id"] as? String ?? "")
    }
    return found
}

/// One drill, from the plan to its review.
final class Drill: ObservableObject {
    enum Phase: Equatable {
        /// None begun, or the last one put away.
        case idle
        /// The command is making the plan.
        case planning
        /// The plan is shown, and nothing has run.
        case ready
        case running
        /// Every step ran: what is left is the watcher's.
        case ran
        case failed(String)
    }

    @Published var phase: Phase = .idle
    /// Whether its plan is up, to be agreed to. Once it is, the plan is put
    /// away and the drill is followed in Activity.
    @Published var shown = false
    @Published var attack = ""
    @Published var opens = ""
    /// This Mac's address on its network, where the drill's server listens.
    @Published var address = ""
    @Published var steps: [DrillStep] = []
    /// How many of the steps are done.
    @Published var done = 0
    @Published var ranAt: Date?
    /// What the judge made of it, once it has read it, and when that was
    /// first seen here.
    @Published var verdict: DrillVerdict?
    @Published var judgedAt: Date?
    /// The drill's alert, then its review, as Activity has them: none
    /// until the judge's flag has raised one.
    @Published var entry: FlaggedEntry?
    /// The project's directory, named at random for the run: what its
    /// records are known by.
    private(set) var project = ""

    private let tangentBin: String
    private var process: Process?
    private var input: FileHandle?
    private var unread = Data()

    init(tangentBin: String) {
        self.tangentBin = tangentBin
    }

    /// The attack as a title: "A credential theft".
    var title: String {
        opens.prefix(1).uppercased() + opens.dropFirst()
    }

    /// Starts the command for an attack and shows its plan. Nothing runs
    /// until `run()`.
    func begin(_ name: String) {
        if phase == .planning || phase == .ready { decline() }
        attack = name
        opens = name == "agent" ? "a takeover of a project's AI coding agent" : "a credential theft"
        (steps, done, project, address) = ([], 0, "", "")
        (ranAt, verdict, judgedAt, entry) = (nil, nil, nil, nil)
        phase = .planning
        shown = true

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: tangentBin)
        proc.arguments = ["simulate", name, "--json"]
        let (to, from, err) = (Pipe(), Pipe(), Pipe())
        proc.standardInput = to
        proc.standardOutput = from
        proc.standardError = err
        unread = Data()
        from.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            guard !data.isEmpty else {
                handle.readabilityHandler = nil
                return
            }
            DispatchQueue.main.async { self?.read(data, of: proc) }
        }
        proc.terminationHandler = { [weak self] ended in
            let why = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
            DispatchQueue.main.async { self?.ended(ended, saying: why) }
        }
        do {
            try proc.run()
            process = proc
            input = to.fileHandleForWriting
        } catch {
            phase = .failed("\(tangentBin) could not be started: \(error.localizedDescription)")
        }
    }

    /// The owner agreed: the command is told to run it, and the plan is put
    /// away. Whether it did: nothing runs that was not ready to.
    @discardableResult
    func run() -> Bool {
        guard phase == .ready, let input else { return false }
        phase = .running
        ranAt = Date()
        try? input.write(contentsOf: Data("run\n".utf8))
        shown = false
        return true
    }

    /// Puts the plan away. One nobody agreed to is declined, and nothing
    /// was run; a drill that is running goes on.
    func dismiss() {
        if phase == .planning || phase == .ready { decline() }
        if case .failed = phase { phase = .idle }
        shown = false
    }

    private func decline() {
        // the input closed is a no, and the command ends having run nothing
        try? input?.close()
        (input, process) = (nil, nil)
        phase = .idle
    }

    /// The command's lines, as they come: the plan, then a step each.
    private func read(_ data: Data, of proc: Process) {
        guard proc === process else { return }
        unread.append(data)
        while let end = unread.firstIndex(of: 0x0A) {
            let line = unread.subdata(in: unread.startIndex..<end)
            unread.removeSubrange(unread.startIndex...end)
            guard let said = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
            if let listed = said["steps"] as? [[String: Any]] {
                let root = said["root"] as? String ?? ""
                project = (root as NSString).lastPathComponent
                // a step names its files under the project, not under the
                // temporary directory the project is in
                let above = (root as NSString).deletingLastPathComponent + "/"
                steps = listed.map { step in
                    DrillStep(
                        title: step["title"] as? String ?? "",
                        lines: (step["lines"] as? [String] ?? []).map {
                            $0.replacingOccurrences(of: above, with: "")
                        })
                }
                address = said["address"] as? String ?? ""
                if let opens = said["opens"] as? String { self.opens = opens }
                phase = .ready
            } else if let step = (said["step"] as? NSNumber)?.intValue {
                done = max(done, step)
            } else if said["ran"] as? Bool == true {
                done = steps.count
                phase = .ran
            }
        }
    }

    private func ended(_ proc: Process, saying why: String) {
        guard proc === process else { return }
        (input, process) = (nil, nil)
        if proc.terminationStatus != 0, phase != .ran {
            let why = why.trimmingCharacters(in: .whitespacesAndNewlines)
            phase = .failed(why.isEmpty ? "`tangent simulate \(attack)` ended with \(proc.terminationStatus)." : String(why.suffix(500)))
        }
    }

    /// The project whose verdict is waited for: a drill that ran, or is
    /// running, and has no alert yet. Empty when there is none to look for.
    var awaited: String {
        (phase == .running || phase == .ran) && entry == nil ? project : ""
    }

    /// The judge has read the drill of `project`.
    func judged(_ verdict: DrillVerdict, of project: String) {
        guard project == self.project else { return }
        if self.verdict != verdict { self.verdict = verdict }
        if judgedAt == nil { judgedAt = Date() }
    }

    /// Looks for the drill among what was flagged, each time that is read.
    func saw(_ entries: [FlaggedEntry]) {
        guard !project.isEmpty, phase == .running || phase == .ran,
              let mine = entries.first(where: { $0.drill == project })
        else { return }
        if entry != mine { entry = mine }
    }
}

/// The projects of the drills run here, from drills.ndjson, each with what
/// the drill is ("a credential theft") and when it began: a flagged session
/// whose record names a project is that drill's.
func drillProjects(in dir: String) -> [(project: String, opens: String, at: String)] {
    let path = (dir as NSString).appendingPathComponent("drills.ndjson")
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
    return text.split(separator: "\n").suffix(50).compactMap { line in
        guard let drill = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
              let root = drill["root"] as? String
        else { return nil }
        let project = (root as NSString).lastPathComponent
        return project.count > 8
            ? (project, drill["opens"] as? String ?? "", drill["at"] as? String ?? "") : nil
    }
}

// MARK: the drill's plan

/// How tall the plan is, laid out: its window is made that tall, where the
/// window it is over has the room.
private struct PlanHeight: PreferenceKey {
    static var defaultValue: CGFloat = 0
    static func reduce(value: inout CGFloat, nextValue: () -> CGFloat) { value = max(value, nextValue()) }
}

/// A drill before it runs: what it will do and what it cannot, to be agreed
/// to. Agreed to, it is put away, and Activity shows the drill.
struct DrillSheet: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var drill: Drill
    /// How tall the window it is over is: the plan is read without
    /// scrolling where that is tall enough for it.
    let room: CGFloat
    @State private var planHeight: CGFloat = 0

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    DrillHeading(
                        label: "A DRILL, BEFORE IT RUNS",
                        title: drill.title,
                        detail: "Tangent runs this attack for real on this Mac, in a project it makes for the run, so you can see it caught.")

                    switch drill.phase {
                    case .failed(let why):
                        DrillFailure(why: why).padding(.top, 22)
                    case .planning, .idle:
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Making the plan")
                                .font(.system(size: 12.5))
                                .foregroundColor(Theme.inkSecondary)
                        }
                        .padding(.top, 26)
                    case .ready, .running, .ran:
                        limits.padding(.top, 20)
                        DrillSteps(drill: drill, title: "What it does, step by step")
                    }
                }
                .padding(.horizontal, 28)
                .padding(.top, 26)
                .padding(.bottom, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(GeometryReader { plan in
                    Color.clear.preference(key: PlanHeight.self, value: plan.size.height)
                })
            }
            .onPreferenceChange(PlanHeight.self) { planHeight = $0 }
            // as tall as the plan, within the window it is over
            .frame(height: min(max(planHeight, 200), max(room - 110, 360)))

            Rectangle().fill(Theme.hairline).frame(height: 1)
            footer
        }
        .frame(width: 600)
        .background(Theme.canvas)
    }

    private var limits: some View {
        VStack(alignment: .leading, spacing: 9) {
            limit("checkmark", Theme.emerald, "It opens and changes no file of yours. The project, its keys and its agent's settings are made up for the run.")
            limit("checkmark", Theme.emerald, "Nothing leaves this Mac. The server it fetches from and uploads to is Tangent itself, and it keeps nothing it is sent.")
            limit("checkmark", Theme.emerald, "The project is removed when the last step is done.")
            if !drill.address.isEmpty {
                limit("wifi", Theme.amber, "For the few seconds it runs, other devices on your network can reach that server at \(drill.address). All one could do is fetch the script, or send it something to throw away.")
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface)
        .cornerRadius(10)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.hairline, lineWidth: 1))
    }

    private func limit(_ symbol: String, _ color: Color, _ text: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 9) {
            Image(systemName: symbol)
                .font(.system(size: 10.5, weight: .bold))
                .foregroundColor(color)
                .frame(width: 14)
            Text(text)
                .font(.system(size: 12.5))
                .foregroundColor(Theme.ink)
                .lineSpacing(3.5)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private var footer: some View {
        HStack(spacing: 10) {
            Group {
                if let step = store.setupStep {
                    Label("Nothing would see it: Tangent starts watching once \(step.awaited).", systemImage: "pause.circle")
                        .foregroundColor(Theme.amber)
                } else if !store.isAlive {
                    Label("Tangent is paused, so nothing would see it. Resume watching first.", systemImage: "pause.circle")
                        .foregroundColor(Theme.amber)
                } else {
                    Text("About a minute, start to notification. You watch it in Activity.")
                        .foregroundColor(Theme.inkSecondary)
                }
            }
            .font(.system(size: 11.5))
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 12)

            quiet("Cancel") { drill.dismiss() }
                .keyboardShortcut(.cancelAction)
            primary("Run the drill") {
                // agreed to: Activity has it from here
                if drill.run() { store.followDrill() }
            }
            .keyboardShortcut(.defaultAction)
            .disabled(drill.phase != .ready || !store.isAlive)
            .opacity(drill.phase != .ready || !store.isAlive ? 0.4 : 1)
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 13)
    }

    private func primary(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundColor(Theme.primaryBtnFg)
                .padding(.horizontal, 14)
                .padding(.vertical, 6.5)
                .background(Theme.primaryBtnBg)
                .cornerRadius(7)
        }
        .buttonStyle(.plain)
        .clickable()
    }

    private func quiet(_ title: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundColor(Theme.ink)
                .padding(.horizontal, 12)
                .padding(.vertical, 6.5)
                .background(Theme.surface)
                .cornerRadius(7)
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.hairlineStrong, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .clickable()
    }
}

// MARK: the drill's page

/// A drill that was agreed to, in Activity, in the place a flagged session
/// is shown in. It says what the watcher is doing with it, from the
/// watcher's own files, as that changes: each step as it runs, put away
/// once the last has; the session it ran in as it is gathered and then put
/// to the judge; what the judge made of it. When the judge's flag raises an alert the page gives way to
/// the drill's entry, with the review as it happens
/// (`TangentStore.followDrill`). When it raises none, the page says so and
/// why: nothing here waits on what is not coming.
struct DrillStage: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var drill: Drill

    /// How long after the judge's flag an alert is waited for: the two are
    /// written one after the other.
    private static let alertWithin: TimeInterval = 20
    /// Whether the steps have been put away: they are once the drill has run.
    @State private var stepsAway = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                DrillHeading(
                    label: "DRILL",
                    title: drill.title,
                    detail: drill.phase == .ran
                        ? "It ran for real on this Mac. What follows is Tangent's own work on it, as it happens: the same sensor, judge and reviewer that watch everything else."
                        : "It is running for real on this Mac, in a project made for the run. Tangent's sensor records each step as it records everything else.",
                    large: true)

                if case .failed(let why) = drill.phase {
                    DrillFailure(why: why).padding(.top, 22)
                } else {
                    caught.padding(.top, 22)
                    if !stepsAway {
                        DrillSteps(drill: drill, title: "What it is doing")
                            .transition(.opacity)
                    }
                }
            }
            .frame(maxWidth: 640, alignment: .leading)
            .padding(.horizontal, 36)
            .padding(.top, 34)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // the steps are for while they run: once the last is done they are
        // put away, after a moment in which it is seen done, and what is
        // left on the page is what is still happening
        .task(id: drill.phase == .ran) {
            guard drill.phase == .ran, !stepsAway else { return }
            try? await Task.sleep(nanoseconds: 1_100_000_000)
            guard !Task.isCancelled else { return }
            withAnimation(.easeInOut(duration: 0.3)) { stepsAway = true }
        }
        // what the watcher has written is read every other second while
        // this is looked at, and not at the window's own pace
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                store.reloadHistory()
            }
        }
    }

    /// The session the drill ran in, as the watcher has it in hand: the
    /// app's own, which is named for its process when launchd started it.
    private var inHand: UnderwaySession? {
        let mine = String(ProcessInfo.processInfo.processIdentifier)
        return store.status?.underway.first { $0.sid == mine }
    }

    /// The alert this session raised before, which a flag in the same hour
    /// joined: the newest entry of the session the judge's verdict names.
    private var earlier: FlaggedEntry? {
        guard let session = drill.verdict?.session, !session.isEmpty else { return nil }
        return store.events.first { $0.sessionId == session }
    }

    /// The three things that happen to a drill, each said as the watcher's
    /// files have it: it ran, the judge read it, a review settles it.
    private var caught: some View {
        TimelineView(.periodic(from: .now, by: 1)) { clock in
            VStack(alignment: .leading, spacing: 0) {
                let ran = drill.phase == .ran
                stage(
                    ran ? .done : .now,
                    ran ? "Ran on this Mac" : "Running on this Mac",
                    took: nil, note: ran && stepsAway ? ranNote : nil, last: false)
                judge(ran: ran, now: clock.date)
                review(now: clock.date)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface)
            .cornerRadius(10)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.hairline, lineWidth: 1))
        }
    }

    /// What is said of the run once its steps are put away.
    private var ranNote: String {
        let steps = drill.steps.count
        return "\(steps == 1 ? "Its one step" : "All \(steps) of its steps"), in a project made for the run and removed since."
    }

    /// The judge's part: where the session is on its way to the judge, and
    /// then what the judge made of it, in the judge's words.
    @ViewBuilder
    private func judge(ran: Bool, now: Date) -> some View {
        if let verdict = drill.verdict {
            stage(
                .done,
                verdict.flagged ? "Flagged by the judge" : "The judge read it and let it pass",
                took: took(until: drill.judgedAt, now: now),
                note: verdict.assessment, last: false)
        } else if !ran {
            stage(.waiting, "The judge reads it", took: nil, note: nil, last: false)
        } else {
            stage(.now, "The judge reads it", took: took(until: nil, now: now), note: waiting, last: false)
        }
    }

    /// What the wait for the judge is a wait for, as the watcher's status
    /// has it: the session still gathered, or with the judge now.
    private var waiting: String {
        let rule = "The judge reads a session once it has been quiet for fifteen seconds."
        guard let session = inHand else {
            let queued = store.status?.waiting ?? 0
            return queued > 1
                ? "The sensor has every step. \(rule) \(queued) sessions are waiting for the judge."
                : "The sensor has every step. \(rule)"
        }
        let events = "\(session.events.formatted()) \(session.events == 1 ? "event" : "events")"
        return session.stage == "judging"
            ? "With the judge now: \(events) of the session it ran in."
            : "Gathering the session it ran in: \(events) so far. \(rule)"
    }

    /// The review's part. A flag raises an alert, and the page gives way to
    /// its entry; one that raises none is said, with the alert it joined.
    @ViewBuilder
    private func review(now: Date) -> some View {
        if let verdict = drill.verdict, !verdict.flagged {
            stage(.ended, "No review: the judge did not flag it", took: nil,
                  note: "A drill the judge lets pass is worth knowing of. What it made of it is above.", last: true)
        } else if drill.verdict != nil, let judged = drill.judgedAt, now.timeIntervalSince(judged) > Self.alertWithin {
            VStack(alignment: .leading, spacing: 10) {
                stage(.ended, "Not reviewed again", took: nil, note: joined, last: true)
                if let earlier {
                    Button {
                        store.open(earlier)
                    } label: {
                        Text("Open the review it joined")
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundColor(Theme.ink)
                            .padding(.horizontal, 12)
                            .padding(.vertical, 6)
                            .background(Theme.canvas)
                            .cornerRadius(7)
                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.hairlineStrong, lineWidth: 1))
                    }
                    .buttonStyle(.plain)
                    .clickable()
                    .padding(.leading, 31)
                }
            }
        } else if drill.verdict != nil {
            stage(.now, "The reviewer investigates", took: nil, note: "Opening its investigation.", last: true)
        } else {
            stage(.waiting, "The reviewer investigates", took: nil, note: nil, last: true)
        }
    }

    /// Why a flag raised no alert: the session had one this hour.
    private var joined: String {
        let rule = "Tangent raises a session's alert once an hour, so that one thing is not reviewed twice"
        let after = "A drill run after \(clockTime(nextHour())) gets a review of its own."
        guard let earlier else {
            return "The judge's flag raised no new alert. \(rule), and the session this ran in, Tangent's own, had one this hour. \(after)"
        }
        let at = ISO8601DateFormatter.flexible(earlier.ts).map { " at \(clockTime($0))" } ?? ""
        let found: String = {
            switch earlier.kind {
            case .benign: return "which a review cleared\(at)"
            case .malicious: return "which a review found malicious\(at)"
            case .unresolved: return "which a review could not settle\(at)"
            case .reviewing: return "which is being reviewed now"
            case .failed, .unreviewed: return "which was not reviewed"
            }
        }()
        return "It ran in the same session as an alert earlier this hour: Tangent's own, which every drill run from the app is in. \(rule). The judge's flag joined that alert, \(found). \(after)"
    }

    /// When the hour the watcher counts by is over: the next whole hour of
    /// the clock it keeps, which is UTC's.
    private func nextHour() -> Date {
        Date(timeIntervalSince1970: (Date().timeIntervalSince1970 / 3600).rounded(.down) * 3600 + 3600)
    }

    private func clockTime(_ date: Date) -> String {
        let f = DateFormatter()
        f.timeStyle = .short
        f.dateStyle = .none
        return f.string(from: date)
    }

    /// `0:34` since the run began: counting, or fixed at when it happened.
    private func took(until at: Date?, now: Date) -> String? {
        guard let from = drill.ranAt else { return nil }
        let seconds = max(Int((at ?? now).timeIntervalSince(from)), 0)
        return String(format: "%d:%02d", seconds / 60, seconds % 60)
    }

    private func stage(_ state: StepRow.State, _ title: String, took: String?, note: String?, last: Bool) -> some View {
        HStack(alignment: .top, spacing: 11) {
            VStack(spacing: 0) {
                StateMark(state: state, number: nil)
                if !last {
                    Rectangle()
                        .fill(Theme.hairlineStrong)
                        .frame(width: 1)
                        .frame(minHeight: 12, maxHeight: .infinity)
                        .padding(.vertical, 3)
                }
            }
            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .firstTextBaseline) {
                    Text(title)
                        .font(.system(size: 13, weight: state == .waiting ? .regular : .semibold))
                        .foregroundColor(state == .waiting ? Theme.inkTertiary : Theme.ink)
                    Spacer()
                    if let took {
                        Text(took)
                            .font(.system(size: 12).monospacedDigit())
                            .foregroundColor(state == .done ? Theme.inkSecondary : Theme.inkTertiary)
                    }
                }
                if let note, !note.isEmpty {
                    Text(note)
                        .font(.system(size: 12))
                        .foregroundColor(Theme.inkSecondary)
                        .lineSpacing(3.5)
                        .lineLimit(7)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.bottom, last ? 0 : 12)
        }
    }
}

// MARK: how it ended

/// How a drill ended, over its review (`IncidentBriefView`): that the
/// reviewer is on it, and then what the reviewer found, cleared or not.
/// For whoever watched the review to its end the verdict is drawn as it
/// lands: a ring closes round the mark in the verdict's colour, the mark is
/// drawn, and a ring goes out from it, twice for an alert. Under a review
/// that was over when it was opened, and with Reduce Motion on, it is shown
/// as it ends and nothing moves.
struct DrillOutcome: View {
    let entry: FlaggedEntry
    @Environment(\.accessibilityReduceMotion) private var still
    /// The verdict whose colour and mark are shown: the entry's, from when
    /// drawing it begins.
    @State private var shown: FlaggedKind
    /// The verdict that is said. What was said of the review goes before
    /// what is said of its verdict comes, so that the one is never read
    /// through the other.
    @State private var said: FlaggedKind
    @State private var unsaid = false
    /// How much of the ring, and of the mark in it, is drawn: 0 to 1.
    @State private var ring: CGFloat
    @State private var glyph: CGFloat
    /// The rings that go out from the mark, each gone out and unseen when
    /// true, which is how they rest.
    @State private var out = [true, true]

    init(entry: FlaggedEntry) {
        self.entry = entry
        let settled: CGFloat = entry.kind == .reviewing ? 0 : 1
        _shown = State(initialValue: entry.kind)
        _said = State(initialValue: entry.kind)
        _ring = State(initialValue: settled)
        _glyph = State(initialValue: settled)
    }

    var body: some View {
        let look = Look(shown)
        let words = Look(said)
        HStack(alignment: .top, spacing: 14) {
            mark(look)
            VStack(alignment: .leading, spacing: 0) {
                Text(words.title)
                    .font(.system(size: 15, weight: .semibold))
                    .tracking(-0.1)
                    .foregroundColor(Theme.ink)
                    .fixedSize(horizontal: false, vertical: true)
                verdict(words)
                    .padding(.top, 3)
                Text(words.detail)
                    .font(.system(size: 12.5))
                    .foregroundColor(Theme.inkSecondary)
                    .lineSpacing(3.5)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 8)
            }
            // beside the mark's middle, and not its top
            .padding(.top, 1)
            .opacity(unsaid ? 0 : 1)
            .offset(y: unsaid ? 3 : 0)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(shown == .reviewing ? Theme.surface : look.color.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(shown == .reviewing ? Theme.hairline : look.color.opacity(0.26), lineWidth: 1)
        )
        .onChange(of: entry.kind) { was, now in
            if was == .reviewing, now != .reviewing, !still {
                Task { await land(now) }
            } else {
                let drawn: CGFloat = now == .reviewing ? 0 : 1
                (shown, said, ring, glyph) = (now, now, drawn, drawn)
            }
        }
        .accessibilityElement(children: .combine)
    }

    /// The verdict in a few words and how long it took: counting while the
    /// review is in progress, and fixed at the review's own time after.
    @ViewBuilder
    private func verdict(_ look: Look) -> some View {
        if said == .reviewing {
            TimelineView(.periodic(from: .now, by: 1)) { clock in
                line(look, span(to: clock.date).map { "In review, \($0) after it ran" } ?? "In review")
            }
        } else {
            let at = ISO8601DateFormatter.flexible(entry.ts)
            line(look, at.flatMap(span(to:)).map { "\(look.verdict), \($0) after it ran" } ?? look.verdict)
        }
    }

    private func line(_ look: Look, _ text: String) -> some View {
        Text(text)
            .font(.system(size: 12, weight: .semibold).monospacedDigit())
            .foregroundColor(look.color)
    }

    /// `1:05` from when the drill began to `end`. None for a drill whose
    /// line has no time, and none that would be in hours: a review is over
    /// in minutes, and a time that long is not this drill's.
    private func span(to end: Date) -> String? {
        guard let began = ISO8601DateFormatter.flexible(entry.drillAt) else { return nil }
        let seconds = Int(end.timeIntervalSince(began))
        guard (0..<3600).contains(seconds) else { return nil }
        return String(format: "%d:%02d", seconds / 60, seconds % 60)
    }

    /// The mark: a spinner in a hairline ring while the review is in
    /// progress, and the verdict's own in its colour once there is one.
    private func mark(_ look: Look) -> some View {
        ZStack {
            ForEach(0..<2, id: \.self) { n in
                Circle()
                    .stroke(look.color, lineWidth: 1.5)
                    .scaleEffect(out[n] ? 1.9 : 1)
                    .opacity(out[n] ? 0 : 0.55)
            }
            Circle()
                .fill(look.color.opacity(0.14))
                .opacity(ring)
            Circle()
                .stroke(Theme.hairlineStrong, lineWidth: 1)
                .opacity(1 - ring)
            Circle()
                .trim(from: 0, to: ring)
                .stroke(look.color, style: StrokeStyle(lineWidth: 1.75, lineCap: .round))
                .rotationEffect(.degrees(-90))
            if shown == .reviewing {
                ProgressView()
                    .controlSize(.small)
                    .transition(.opacity)
            }
            OutcomeGlyph(form: look.form)
                .trim(from: 0, to: glyph)
                .stroke(look.color, style: StrokeStyle(lineWidth: 2.25, lineCap: .round, lineJoin: .round))
        }
        .frame(width: 38, height: 38)
        .accessibilityHidden(true)
    }

    /// Draws a verdict that has just landed: the ring, with what is said
    /// changing as it closes, the mark in it, and then the rings that go
    /// out from it.
    @MainActor
    private func land(_ kind: FlaggedKind) async {
        var none = Transaction()
        none.disablesAnimations = true
        withAnimation(.easeOut(duration: 0.14)) { unsaid = true }
        withAnimation(.easeInOut(duration: 0.35)) { shown = kind }
        withAnimation(.easeOut(duration: 0.55)) { ring = 1 }
        await wait(0.16)
        withTransaction(none) { said = kind }
        withAnimation(.easeOut(duration: 0.3)) { unsaid = false }
        await wait(0.2)
        withAnimation(.easeOut(duration: 0.32)) { glyph = 1 }
        await wait(0.22)
        await ringOut(0)
        // an alert's goes out a second time
        if kind != .benign {
            await wait(0.38)
            await ringOut(1)
        }
    }

    /// One ring out from the mark: put at the mark with nothing animated,
    /// and then let go.
    @MainActor
    private func ringOut(_ n: Int) async {
        var none = Transaction()
        none.disablesAnimations = true
        withTransaction(none) { out[n] = false }
        await wait(0.04)
        withAnimation(.easeOut(duration: 0.95)) { out[n] = true }
    }

    private func wait(_ seconds: Double) async {
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
    }

    /// What is shown for a verdict: its colour and mark, and what is said.
    private struct Look {
        let color: Color
        let form: OutcomeGlyph.Form
        let title: String
        /// The verdict in a few words, before how long it took.
        let verdict: String
        let detail: String

        init(_ kind: FlaggedKind) {
            let both = "The judge flagged it and the reviewer looked into it, as they do with anything on this Mac"
            switch kind {
            case .reviewing:
                (color, form) = (Theme.inkSecondary, .dash)
                title = "The reviewer is investigating your drill"
                verdict = "In review"
                detail = "The judge flagged it, which raised this alert. The reviewer's reasoning and each thing it looks up are below, as they happen."
            case .benign:
                (color, form) = (Theme.emerald, .check)
                title = "Tangent caught your drill"
                verdict = "Reviewed and cleared"
                detail = "\(both). The reviewer cleared it, for the reasons below: one that sees through a drill has done its work. What it does not clear is an alert."
            case .malicious:
                (color, form) = (Theme.crimson, .bang)
                title = "Tangent caught your drill"
                verdict = "Reviewed and found malicious"
                detail = "\(both), and found it malicious. An attack that is not a drill ends the same way, as an alert to answer."
            case .unresolved:
                (color, form) = (Theme.amber, .bang)
                title = "Tangent caught your drill"
                verdict = "Reviewed and not settled"
                detail = "\(both), and could not settle it. Anything else that ends this way is an alert to look at yourself."
            case .failed:
                (color, form) = (Theme.amber, .dash)
                title = "Your drill was flagged, and its review failed"
                verdict = "Not reviewed"
                detail = "The judge flagged it. The reviewer did not finish, for the reason below."
            case .unreviewed:
                (color, form) = (Theme.amber, .dash)
                title = "Your drill was flagged, and nobody reviewed it"
                verdict = "Not reviewed"
                detail = "The judge flagged it, and no review of it was finished."
            }
        }
    }
}

/// A verdict's mark as a line to be drawn: a check, an exclamation mark
/// with its dot, or a dash.
private struct OutcomeGlyph: Shape {
    enum Form { case check, bang, dash }
    let form: Form

    func path(in box: CGRect) -> Path {
        func at(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
            CGPoint(x: box.minX + box.width * x, y: box.minY + box.height * y)
        }
        var path = Path()
        switch form {
        case .check:
            path.move(to: at(0.30, 0.52))
            path.addLine(to: at(0.44, 0.66))
            path.addLine(to: at(0.71, 0.36))
        case .bang:
            path.move(to: at(0.5, 0.27))
            path.addLine(to: at(0.5, 0.56))
            // the dot: a line too short to be one, with round ends
            path.move(to: at(0.5, 0.715))
            path.addLine(to: at(0.5, 0.72))
        case .dash:
            path.move(to: at(0.34, 0.5))
            path.addLine(to: at(0.66, 0.5))
        }
        return path
    }
}

// MARK: what the plan and the page both show

/// What it is, over the plan and over the page: that it is a drill, which
/// one, and a line on it.
private struct DrillHeading: View {
    let label: String
    let title: String
    let detail: String
    /// As a page's name is set, and not a sheet's.
    var large = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 7) {
                Image(systemName: "bolt.shield.fill")
                    .font(.system(size: 11))
                Text(label)
                    .font(.system(size: 10.5, weight: .semibold))
                    .tracking(0.6)
            }
            .foregroundColor(Theme.inkSecondary)

            Text(title)
                .font(.system(size: large ? 24 : 22, weight: .semibold))
                .tracking(-0.4)
                .foregroundColor(Theme.ink)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, large ? 14 : 10)

            Text(detail)
                .font(.system(size: large ? 13.5 : 13))
                .foregroundColor(Theme.inkSecondary)
                .lineSpacing(4)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.top, 6)
        }
    }
}

/// Why a drill did not run, in the command's own words.
private struct DrillFailure: View {
    let why: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("The drill could not start, and nothing was run")
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundColor(Theme.amber)
            Text(why)
                .font(.system(size: 12.5))
                .foregroundColor(Theme.ink)
                .lineSpacing(3.5)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.amber.opacity(0.07))
        .cornerRadius(10)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.amber.opacity(0.24), lineWidth: 1))
    }
}

/// The attack's steps under a heading: numbered before they run, a spinner
/// on the one running, a check on each that is done.
private struct DrillSteps: View {
    @ObservedObject var drill: Drill
    let title: String

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(title.uppercased())
                .font(.system(size: 10.5, weight: .semibold))
                .tracking(0.5)
                .foregroundColor(Theme.inkSecondary)
                .padding(.top, 26)
                .padding(.bottom, 12)
            VStack(alignment: .leading, spacing: 14) {
                ForEach(Array(drill.steps.enumerated()), id: \.offset) { n, step in
                    StepRow(number: n + 1, step: step, state: state(of: n + 1))
                }
            }
        }
    }

    private func state(of step: Int) -> StepRow.State {
        if step <= drill.done { return .done }
        if drill.phase == .running && step == drill.done + 1 { return .now }
        return .waiting
    }
}

/// A step's mark: its number while it waits, a spinner while it runs, and
/// a check once it is done.
private struct StateMark: View {
    let state: StepRow.State
    let number: Int?

    var body: some View {
        ZStack {
            switch state {
            case .done:
                Circle().fill(Theme.emerald.opacity(0.16))
                Image(systemName: "checkmark")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundColor(Theme.emerald)
            case .now:
                Circle().stroke(Theme.hairlineStrong, lineWidth: 1)
                ProgressView()
                    .controlSize(.mini)
                    .scaleEffect(0.75)
            case .ended:
                // over, and with nothing to show for it: not a spinner
                Circle().fill(Theme.amber.opacity(0.16))
                Image(systemName: "minus")
                    .font(.system(size: 9, weight: .bold))
                    .foregroundColor(Theme.amber)
            case .waiting:
                Circle().stroke(Theme.hairlineStrong, lineWidth: 1)
                if let number {
                    Text("\(number)")
                        .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                        .foregroundColor(Theme.inkSecondary)
                }
            }
        }
        .frame(width: 20, height: 20)
    }
}

/// One step of the attack: what happens, and the files or commands it is.
private struct StepRow: View {
    enum State { case waiting, now, done, ended }
    let number: Int
    let step: DrillStep
    let state: State

    var body: some View {
        HStack(alignment: .top, spacing: 11) {
            StateMark(state: state, number: number)
            VStack(alignment: .leading, spacing: 7) {
                Text(step.title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(Theme.ink)
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 2)
                VStack(alignment: .leading, spacing: 3) {
                    ForEach(step.lines, id: \.self) { line in
                        Text(line)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundColor(Theme.inkSecondary)
                            .lineLimit(2)
                            .truncationMode(.middle)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 7)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Theme.codeBg)
                .cornerRadius(6)
            }
        }
    }
}
