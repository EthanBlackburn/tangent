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
    /// The drill's alert, then its review, as Activity has them: none
    /// until the judge has flagged it.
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
        (ranAt, entry) = (nil, nil)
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

    /// Looks for the drill among what was flagged, each time that is read.
    func saw(_ entries: [FlaggedEntry]) {
        guard !project.isEmpty, phase == .running || phase == .ran,
              let mine = entries.first(where: { $0.drill == project })
        else { return }
        if entry != mine { entry = mine }
    }
}

/// The projects of the drills run here, from drills.ndjson, each with what
/// the drill is ("a credential theft"): a flagged session whose record
/// names a project is that drill's.
func drillProjects(in dir: String) -> [(project: String, opens: String)] {
    let path = (dir as NSString).appendingPathComponent("drills.ndjson")
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
    return text.split(separator: "\n").suffix(50).compactMap { line in
        guard let drill = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
              let root = drill["root"] as? String
        else { return nil }
        let project = (root as NSString).lastPathComponent
        return project.count > 8 ? (project, drill["opens"] as? String ?? "") : nil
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
/// is shown in: each step as it runs, and then the wait for the judge, which
/// reads a session once it has gone quiet. When the judge flags it the page
/// gives way to the drill's entry, with the review as it happens
/// (`TangentStore.followDrill`).
struct DrillStage: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var drill: Drill

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                DrillHeading(
                    label: "DRILL",
                    title: drill.title,
                    detail: drill.phase == .ran
                        ? "It ran for real on this Mac. The judge reads it next, and the moment it is flagged this page becomes its investigation: the reviewer's reasoning and each thing it looks up, as it happens."
                        : "It is running for real on this Mac, in a project made for the run. Tangent's sensor records each step as it records everything else.",
                    large: true)

                if case .failed(let why) = drill.phase {
                    DrillFailure(why: why).padding(.top, 22)
                } else {
                    caught.padding(.top, 22)
                    DrillSteps(drill: drill, title: drill.phase == .ran ? "What it did" : "What it is doing")
                }
            }
            .frame(maxWidth: 640, alignment: .leading)
            .padding(.horizontal, 36)
            .padding(.top, 34)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    /// The three things that happen to a drill, the first two with how long
    /// after the run began they took: it ran, the judge flagged it, a review
    /// settled it. The third is the entry's to show.
    private var caught: some View {
        TimelineView(.periodic(from: .now, by: 1)) { clock in
            VStack(alignment: .leading, spacing: 0) {
                let ran = drill.phase == .ran
                stage(
                    ran ? .done : .now,
                    ran ? "Ran on this Mac" : "Running on this Mac",
                    took: nil, note: nil, last: false)
                stage(
                    ran ? .now : .waiting,
                    "The judge reads it",
                    took: took(ran: ran, now: clock.date),
                    note: ran
                        ? "The sensor has every step. The judge reads a session once it has been quiet for fifteen seconds."
                        : nil,
                    last: false)
                stage(.waiting, "The reviewer investigates", took: nil, note: nil, last: true)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface)
            .cornerRadius(10)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.hairline, lineWidth: 1))
        }
    }

    /// `0:34` since the run began, counting.
    private func took(ran: Bool, now: Date) -> String? {
        guard ran, let from = drill.ranAt else { return nil }
        let seconds = max(Int(now.timeIntervalSince(from)), 0)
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
                            .foregroundColor(Theme.inkTertiary)
                    }
                }
                if let note, !note.isEmpty {
                    Text(note)
                        .font(.system(size: 12))
                        .foregroundColor(Theme.inkSecondary)
                        .lineSpacing(3.5)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.bottom, last ? 0 : 12)
        }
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
    enum State { case waiting, now, done }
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
