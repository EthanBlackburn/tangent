// A session that is not judged yet, opened: one window of it as the judge
// will read it, from `tangent session`. The watcher's status names the
// sessions it has in hand; this is what is in one of them.

import SwiftUI

/// One window of a session, summed up as the judge's summary is.
struct SessionSummary: Equatable {
    struct Program: Identifiable, Equatable {
        let id: Int
        let name: String
        let path: String
        /// Who signed it, in a few words: `Apple`, its signer and team, or
        /// that it is unsigned.
        let signer: String
        let unsigned: Bool
        /// What started it, nearest first.
        let parents: [String]
        let events: Int
        let ran: [String]
        /// The command it was started with, when that was before this window.
        let ranEarlier: String
        /// What was done to files, each kind with the files it was done to.
        let files: [Files]
        let connected: [String]
        let other: [String]
    }

    struct Files: Identifiable, Equatable {
        var id: String { change }
        let change: String
        let paths: [String]
    }

    struct Asked: Identifiable, Equatable {
        let id: Int
        let at: String
        let agent: String
        let prompt: String
    }

    let events: Int
    /// A service of macOS's own that did nothing on record: it gets no
    /// summary, and is not judged.
    let idle: Bool
    let entry: String
    let from: String
    let to: String
    let programs: [Program]
    let asked: [Asked]

    /// The program a page is about: the one that did the most, which the
    /// summary puts first. Not xpcproxy where there is another: launchd
    /// starts every job through it, and it says nothing of what the job is.
    var main: Program? { programs.first { $0.name != "xpcproxy" } ?? programs.first }

    /// What a person would call the session: the agent that was asked, or
    /// that program.
    var title: String? { asked.last.map { agentName($0.agent) } ?? main?.name }

    static func parse(_ data: Data) -> SessionSummary? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let events = obj["events"] as? Int
        else { return nil }
        return of(obj["summary"] as? [String: Any] ?? [:], events: events, idle: obj["idle"] as? Bool ?? false)
    }

    /// From a summary as the plugin writes it: `tangent session`'s, or a
    /// judged session's record, which is its summary with the verdict on it.
    static func of(_ summary: [String: Any], events: Int? = nil, idle: Bool = false) -> SessionSummary {
        let session = summary["session"] as? [String: Any] ?? [:]
        let events = events ?? (session["events"] as? Int ?? 0)
        // a value as a line: a string as it is, anything else as its JSON
        func line(_ v: Any) -> String {
            if let s = v as? String { return s }
            if let d = v as? [String: Any], let name = (d["name"] ?? d["path"]) as? String { return name }
            guard let data = try? JSONSerialization.data(withJSONObject: v, options: [.fragmentsAllowed, .sortedKeys]) else { return "" }
            return String(decoding: data, as: UTF8.self)
        }
        func lines(_ v: Any?) -> [String] { (v as? [Any] ?? []).map(line).filter { !$0.isEmpty } }
        let programs = (summary["programs"] as? [[String: Any]] ?? []).enumerated().map { i, p -> Program in
            let signer = p["signer"] as? String ?? ""
            let team = p["team"] as? String ?? ""
            let apple = p["platform"] as? Bool ?? false
            let files = (p["files"] as? [String: Any] ?? [:])
                .map { Files(change: $0.key, paths: lines($0.value)) }
                .sorted { $0.change < $1.change }
            return Program(
                id: i,
                // one the log has no name for is named by its path: its file's name here
                name: ((p["program"] as? String ?? "?") as NSString).lastPathComponent,
                path: p["path"] as? String ?? "",
                signer: apple ? "Apple" : (signer.isEmpty ? "Unsigned" : (team.isEmpty ? signer : "\(signer) (\(team))")),
                unsigned: !apple && signer.isEmpty,
                parents: lines(p["parents"]),
                events: p["events"] as? Int ?? 0,
                ran: lines(p["ran"]),
                ranEarlier: p["ran_earlier"] as? String ?? "",
                files: files,
                connected: lines(p["connected"]),
                other: lines(p["other"])
            )
        }
        let asked = (summary["asked"] as? [[String: Any]] ?? []).enumerated().map { i, a in
            Asked(id: i, at: a["at"] as? String ?? "", agent: a["agent"] as? String ?? "", prompt: a["prompt"] as? String ?? "")
        }
        return SessionSummary(
            events: events,
            idle: idle,
            entry: session["entry"] as? String ?? "",
            from: session["from"] as? String ?? "",
            to: session["to"] as? String ?? "",
            programs: programs,
            asked: asked
        )
    }
}

/// An agent as a person names it.
func agentName(_ agent: String) -> String {
    agent == "claude-code" || agent.isEmpty ? "Claude Code" : agent
}

/// Asks `tangent session` for the window that is open, and holds its answer.
final class SessionModel: ObservableObject {
    @Published private(set) var summary: SessionSummary?
    @Published private(set) var failure: String?
    /// The window the summary is of.
    private var shown = ""
    private let tangentBin: String
    /// Only the last question's answer is kept.
    private var asked = 0

    init(tangentBin: String) {
        self.tangentBin = tangentBin
    }

    func load(sid: String, window: String) {
        asked += 1
        let (mine, bin, key) = (asked, tangentBin, "\(sid)|\(window)")
        // another window's summary is not shown while this one's is read
        if key != shown {
            summary = nil
            failure = nil
            shown = key
        }
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["session", "--id", sid, "--window", window]
            let (out, err) = (Pipe(), Pipe())
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = err
            var summary: SessionSummary?
            var failure: String?
            do {
                try proc.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                let said = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                proc.waitUntilExit()
                summary = SessionSummary.parse(data)
                if summary == nil {
                    let why = said.trimmingCharacters(in: .whitespacesAndNewlines)
                    failure = why.isEmpty ? "`tangent session` gave nothing." : String(why.suffix(400))
                }
            } catch {
                failure = "\(bin) could not be started: \(error.localizedDescription)"
            }
            DispatchQueue.main.async {
                guard let self, mine == self.asked else { return }
                self.failure = failure
                if let summary { self.summary = summary }
            }
        }
    }
}

/// `10:42:07 AM`, from a record's time.
func clock(_ rfc3339: String) -> String {
    let parse = ISO8601DateFormatter()
    parse.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    var date = parse.date(from: rfc3339)
    if date == nil {
        parse.formatOptions = [.withInternetDateTime]
        date = parse.date(from: rfc3339)
    }
    guard let date else { return rfc3339 }
    let f = DateFormatter()
    f.locale = Locale.current
    f.dateFormat = DateFormatter.dateFormat(fromTemplate: "jmmss", options: 0, locale: f.locale)
    return f.string(from: date)
}

struct SessionStage: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var model: SessionModel
    /// The session as it was when it was chosen.
    let chosen: UnderwaySession

    /// As the watcher has it now, while it still names it.
    private var live: UnderwaySession? {
        store.status?.underway.first { $0.key == chosen.key }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                header
                Text(explained)
                    .font(.system(size: 13))
                    .foregroundColor(Theme.inkSecondary)
                    .lineSpacing(3)
                    .fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 14)
                Rectangle()
                    .fill(Theme.hairline)
                    .frame(height: 1)
                    .padding(.vertical, 20)
                if let summary = model.summary {
                    if summary.events == 0 {
                        note("Nothing is recorded for it yet.")
                    } else {
                        SessionContent(summary: summary)
                    }
                } else if let failure = model.failure {
                    note(failure)
                } else {
                    ProgressView()
                        .controlSize(.small)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.top, 30)
                }
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 30)
            .frame(maxWidth: 760, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // read again as the session gathers more, and when it goes to the judge
        .task(id: "\(chosen.key)|\(live?.events ?? -1)|\(live?.stage ?? "")") {
            model.load(sid: chosen.sid, window: chosen.window)
        }
    }

    private var stage: (String, Color) {
        switch live?.stage {
        case "judging": return ("With the judge", Theme.amber)
        case "grouping": return ("Collecting", Theme.inkSecondary)
        default: return ("No longer in progress", Theme.inkTertiary)
        }
    }

    /// What is on the page, in a sentence or two, by where the session is.
    private var explained: String {
        let what = "A session is everything one launch started: a terminal tab, an app, a background service."
        if model.summary?.idle == true {
            return "\(what) This one is macOS starting a service of its own that did nothing else, so it is not sent to the judge."
        }
        switch live?.stage {
        case "judging": return "\(what) The judge is reading this one now. Below is what it was sent."
        case "grouping": return "\(what) Tangent is still collecting what this one does, and the judge reads it once it goes quiet. Below is what it has done so far."
        default: return "\(what) This one is no longer in progress. Below is what it did."
        }
    }

    /// The program the page is about: the one that did the most, which the
    /// summary puts first. A session launchd started is entered through
    /// xpcproxy, which says nothing of what it is.
    private var main: SessionSummary.Program? { model.summary?.main }

    @ViewBuilder
    private var header: some View {
        let entry = (chosen.entry as NSString).lastPathComponent
        HStack(spacing: 10) {
            HStack(spacing: 6) {
                Circle()
                    .fill(stage.1)
                    .frame(width: 7, height: 7)
                Text(stage.0)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundColor(stage.1)
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 4)
            .background(stage.1.opacity(0.12))
            .clipShape(Capsule())

            if let summary = model.summary, !summary.from.isEmpty {
                Text(summary.from == summary.to ? clock(summary.from) : "\(clock(summary.from)) – \(clock(summary.to))")
                    .font(.system(size: 12).monospacedDigit())
                    .foregroundColor(Theme.inkTertiary)
            }
            Spacer()
        }

        Text(model.summary?.title ?? (chosen.name.isEmpty ? (entry.isEmpty ? "Unknown" : entry) : chosen.name))
            .font(.system(size: 24, weight: .semibold))
            .tracking(-0.4)
            .foregroundColor(Theme.ink)
            .textSelection(.enabled)
            .padding(.top, 16)

        if let main {
            Text(SessionContent.about(main, named: model.summary?.title != main.name))
                .font(.system(size: 12.5))
                .foregroundColor(Theme.inkSecondary)
                .textSelection(.enabled)
                .padding(.top, 5)
        }
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13))
            .foregroundColor(Theme.inkSecondary)
            .lineSpacing(3)
            .fixedSize(horizontal: false, vertical: true)
    }
}

/// What a session did, as its summary has it: what was asked of an agent,
/// what the program that did the most did, and the other programs. The same
/// for a session still in progress and for one the judge has read.
struct SessionContent: View {
    let summary: SessionSummary

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            content
        }
    }

    /// A program in a line: who signed it, what started it, how much it did.
    static func about(_ program: SessionSummary.Program, named: Bool = false) -> String {
        // under a title that is not the program's name, its name goes first
        var parts = named ? ["Mostly \(program.name)"] : []
        parts.append(program.unsigned ? "Unsigned" : "Signed by \(program.signer)")
        if !program.parents.isEmpty {
            let chain = program.parents.map { ($0 as NSString).lastPathComponent }
            parts.append("started by \(chain.joined(separator: ", from "))")
        }
        parts.append("\(program.events) event\(program.events == 1 ? "" : "s")")
        return parts.joined(separator: " · ")
    }

    /// What a program did, each kind with its lines. A command that is
    /// only the program's own name says nothing the heading has not.
    private func did(_ program: SessionSummary.Program) -> [(String, [String])] {
        var out: [(String, [String])] = []
        let ran = program.ran.filter { line in
            let bare = line.components(separatedBy: " ×").first ?? line
            return bare != program.path && (bare as NSString).lastPathComponent != program.name
        }
        if !ran.isEmpty { out.append(("Ran", ran)) }
        if !program.ranEarlier.isEmpty { out.append(("Started earlier as", [program.ranEarlier])) }
        for files in program.files {
            out.append(("Files \(files.change)", files.paths))
        }
        if !program.connected.isEmpty { out.append(("Connected to", program.connected)) }
        if !program.other.isEmpty { out.append(("Also", program.other)) }
        return out
    }

    @ViewBuilder
    private var content: some View {
        if !summary.asked.isEmpty {
            label("What was asked")
            VStack(alignment: .leading, spacing: 8) {
                ForEach(summary.asked) { asked in
                    VStack(alignment: .leading, spacing: 4) {
                        Text([asked.agent, clock(asked.at)].filter { !$0.isEmpty }.joined(separator: " · "))
                            .font(.system(size: 11.5))
                            .foregroundColor(Theme.inkTertiary)
                        Text(asked.prompt)
                            .font(.system(size: 13))
                            .foregroundColor(Theme.ink)
                            .lineSpacing(3)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 11)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Theme.surface)
                    .cornerRadius(9)
                }
            }
            .padding(.top, 10)
            .padding(.bottom, 22)
        }

        if let main = summary.main {
            label("What it did")
            let actions = did(main)
            if actions.isEmpty {
                note("It started, and nothing else is recorded.")
                    .padding(.top, 8)
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(Array(actions.enumerated()), id: \.offset) { _, action in
                        lines(action.0, action.1)
                    }
                }
                .padding(.top, 10)
            }
        }

        let others = summary.programs.filter { $0.id != summary.main?.id }
        if !others.isEmpty {
            label("Other programs in this session")
                .padding(.top, 26)
            VStack(alignment: .leading, spacing: 10) {
                ForEach(others) { program in
                    other(program)
                }
            }
            .padding(.top, 10)
        }
    }

    private func label(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundColor(Theme.inkSecondary)
    }

    /// One kind of thing a program did, and each of them under it.
    private func lines(_ what: String, _ lines: [String]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(what)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkTertiary)
            ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                Text(line)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(Theme.ink)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    /// A program other than the one the page is about, in a box of its own.
    private func other(_ program: SessionSummary.Program) -> some View {
        let actions = did(program)
        return VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text(program.name)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(Theme.ink)
                    .textSelection(.enabled)
                Text(Self.about(program))
                    .font(.system(size: 11.5))
                    .foregroundColor(Theme.inkTertiary)
            }
            ForEach(Array(actions.enumerated()), id: \.offset) { _, action in
                lines(action.0, action.1)
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface)
        .cornerRadius(9)
    }

    private func note(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13))
            .foregroundColor(Theme.inkSecondary)
            .lineSpacing(3)
            .fixedSize(horizontal: false, vertical: true)
    }
}
