// drill.swift: a drill, run from the app. `tangent simulate` runs an attack
// for real on this Mac, in a project made for it, for the watcher to catch.
// Here its owner is shown each step it will take and what it cannot do,
// agrees in this window and not in a terminal, and then watches it run, be
// flagged, and be reviewed.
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
    /// Whether its window is up. A drill that is running goes on without it.
    @Published var shown = false
    @Published var attack = ""
    @Published var opens = ""
    /// This Mac's address on its network, where the drill's server listens.
    @Published var address = ""
    @Published var steps: [DrillStep] = []
    /// How many of the steps are done.
    @Published var done = 0
    @Published var ranAt: Date?
    /// When its alert was first seen here, and its review.
    @Published var flaggedAt: Date?
    @Published var reviewedAt: Date?
    /// The drill's alert, then its review, as Activity has them.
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
        (ranAt, flaggedAt, reviewedAt, entry) = (nil, nil, nil, nil)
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

    /// The owner agreed: the command is told to run it.
    func run() {
        guard phase == .ready, let input else { return }
        phase = .running
        ranAt = Date()
        try? input.write(contentsOf: Data("run\n".utf8))
    }

    /// Puts the window away. A plan nobody agreed to is declined, and
    /// nothing was run; a drill that is running goes on.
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
        if flaggedAt == nil { flaggedAt = Date() }
        if mine.kind != .reviewing, reviewedAt == nil { reviewedAt = Date() }
        if entry != mine { entry = mine }
    }
}

/// The projects of the drills run here, from drills.ndjson: a flagged
/// session whose record names one is a drill's.
func drillProjects(in dir: String) -> [String] {
    let path = (dir as NSString).appendingPathComponent("drills.ndjson")
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [] }
    return text.split(separator: "\n").suffix(50).compactMap { line in
        guard let drill = (try? JSONSerialization.jsonObject(with: Data(line.utf8))) as? [String: Any],
              let root = drill["root"] as? String
        else { return nil }
        let project = (root as NSString).lastPathComponent
        return project.count > 8 ? project : nil
    }
}

// MARK: the drill's window

struct DrillSheet: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var drill: Drill

    private var agreed: Bool { drill.phase == .running || drill.phase == .ran }

    var body: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 7) {
                        Image(systemName: "bolt.shield.fill")
                            .font(.system(size: 11))
                        Text(agreed ? "DRILL" : "A DRILL, BEFORE IT RUNS")
                            .font(.system(size: 10.5, weight: .semibold))
                            .tracking(0.6)
                    }
                    .foregroundColor(Theme.inkSecondary)

                    Text(drill.title)
                        .font(.system(size: 22, weight: .semibold))
                        .tracking(-0.4)
                        .foregroundColor(Theme.ink)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 10)

                    Text(agreed
                        ? "It ran for real on this Mac. What follows is Tangent's own work: the same sensor, judge and reviewer that watch everything else."
                        : "Tangent runs this attack for real on this Mac, in a project it makes for the run, so you can see it caught.")
                        .font(.system(size: 13))
                        .foregroundColor(Theme.inkSecondary)
                        .lineSpacing(4)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 6)

                    switch drill.phase {
                    case .failed(let why):
                        failed(why)
                    case .planning, .idle:
                        HStack(spacing: 8) {
                            ProgressView().controlSize(.small)
                            Text("Making the plan")
                                .font(.system(size: 12.5))
                                .foregroundColor(Theme.inkSecondary)
                        }
                        .padding(.top, 26)
                    case .ready, .running, .ran:
                        if agreed {
                            caught.padding(.top, 22)
                        } else {
                            limits.padding(.top, 20)
                        }
                        section(agreed ? "What it did" : "What it does, step by step")
                        VStack(alignment: .leading, spacing: 14) {
                            ForEach(Array(drill.steps.enumerated()), id: \.offset) { n, step in
                                StepRow(number: n + 1, step: step, state: state(of: n + 1))
                            }
                        }
                    }
                }
                .padding(.horizontal, 28)
                .padding(.top, 26)
                .padding(.bottom, 24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Rectangle().fill(Theme.hairline).frame(height: 1)
            footer
        }
        .frame(width: 580, height: 680)
        .background(Theme.canvas)
    }

    private func section(_ title: String) -> some View {
        Text(title.uppercased())
            .font(.system(size: 10.5, weight: .semibold))
            .tracking(0.5)
            .foregroundColor(Theme.inkSecondary)
            .padding(.top, 26)
            .padding(.bottom, 12)
    }

    private func state(of step: Int) -> StepRow.State {
        if step <= drill.done { return .done }
        if drill.phase == .running && step == drill.done + 1 { return .now }
        return .waiting
    }

    // MARK: before it runs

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

    private func failed(_ why: String) -> some View {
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
        .padding(.top, 22)
    }

    // MARK: after: what Tangent made of it

    /// The three things that happen to a drill, each with how long after
    /// the run it happened: it ran, the judge flagged it, a review settled it.
    private var caught: some View {
        TimelineView(.periodic(from: .now, by: 1)) { clock in
            VStack(alignment: .leading, spacing: 0) {
                let ran = drill.phase == .ran
                stage(
                    ran ? .done : .now,
                    ran ? "Ran on this Mac" : "Running on this Mac",
                    took: nil,
                    note: nil, last: false)
                stage(
                    drill.flaggedAt != nil ? .done : (ran ? .now : .waiting),
                    drill.flaggedAt != nil ? "Flagged by the judge" : "The judge reads it",
                    took: took(drill.flaggedAt, ran: ran, now: clock.date),
                    note: drill.flaggedAt == nil && ran
                        ? "The sensor has every step. The judge reads a session once it has been quiet for fifteen seconds."
                        : nil,
                    last: false)
                stage(
                    drill.reviewedAt != nil ? .done : (drill.flaggedAt != nil ? .now : .waiting),
                    reviewTitle,
                    took: drill.flaggedAt == nil ? nil : took(drill.reviewedAt, ran: true, now: clock.date),
                    note: reviewNote, last: true)
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.surface)
            .cornerRadius(10)
            .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.hairline, lineWidth: 1))
        }
    }

    private var reviewTitle: String {
        guard drill.reviewedAt != nil, let entry = drill.entry else {
            return drill.flaggedAt == nil ? "A review settles it" : "The reviewer is going through its records"
        }
        switch entry.kind {
        case .malicious: return "Reviewed: malicious"
        case .unresolved: return "Reviewed: needs a look"
        case .benign: return "Reviewed: cleared"
        default: return "The review did not finish"
        }
    }

    private var reviewNote: String? {
        guard let entry = drill.entry else { return nil }
        if drill.reviewedAt != nil { return entry.finding }
        return entry.judgeNote.isEmpty ? nil : entry.judgeNote
    }

    /// `0:34` after the run: fixed once it happened, counting while waited for.
    private func took(_ at: Date?, ran: Bool, now: Date) -> String? {
        guard ran, let from = drill.ranAt else { return nil }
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
                        .lineLimit(6)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .padding(.bottom, last ? 0 : 12)
        }
    }

    // MARK: the buttons

    private var footer: some View {
        HStack(spacing: 10) {
            Group {
                if let step = store.setupStep, !agreed {
                    Label("Nothing would see it: Tangent starts watching once \(step.awaited).", systemImage: "pause.circle")
                        .foregroundColor(Theme.amber)
                } else if !store.isAlive && !agreed {
                    Label("Tangent is paused, so nothing would see it. Resume watching first.", systemImage: "pause.circle")
                        .foregroundColor(Theme.amber)
                } else if drill.reviewedAt != nil {
                    Text("The notification that just arrived is this drill's.")
                        .foregroundColor(Theme.inkSecondary)
                } else if agreed {
                    Text("A notification names the drill when its review is in. You can close this.")
                        .foregroundColor(Theme.inkSecondary)
                } else {
                    Text("About a minute, start to notification.")
                        .foregroundColor(Theme.inkSecondary)
                }
            }
            .font(.system(size: 11.5))
            .lineLimit(2)
            .fixedSize(horizontal: false, vertical: true)

            Spacer(minLength: 12)

            if agreed, drill.reviewedAt != nil, let entry = drill.entry {
                quiet("Open the review") {
                    store.selectedTab = .activity
                    store.folded.remove(.done)
                    store.choose(entry)
                    drill.dismiss()
                }
            }
            if agreed {
                primary("Done") { drill.dismiss() }
                    .keyboardShortcut(.defaultAction)
            } else {
                quiet("Cancel") { drill.dismiss() }
                    .keyboardShortcut(.cancelAction)
                primary("Run the drill") { drill.run() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(drill.phase != .ready || !store.isAlive)
                    .opacity(drill.phase != .ready || !store.isAlive ? 0.4 : 1)
            }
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
