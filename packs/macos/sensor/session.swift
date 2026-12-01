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

    static func parse(_ data: Data) -> SessionSummary? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let events = obj["events"] as? Int
        else { return nil }
        let summary = obj["summary"] as? [String: Any] ?? [:]
        let session = summary["session"] as? [String: Any] ?? [:]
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
                signer: apple ? "Apple" : (signer.isEmpty ? "Unsigned" : [signer, team].filter { !$0.isEmpty }.joined(separator: " · ")),
                unsigned: !apple && signer.isEmpty,
                parents: lines(p["parents"]),
                events: p["events"] as? Int ?? 0,
                ran: lines(p["ran"]) + ((p["ran_earlier"] as? String).map { ["earlier: \($0)"] } ?? []),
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
            idle: obj["idle"] as? Bool ?? false,
            entry: session["entry"] as? String ?? "",
            from: session["from"] as? String ?? "",
            to: session["to"] as? String ?? "",
            programs: programs,
            asked: asked
        )
    }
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
private func clock(_ rfc3339: String) -> String {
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
                Rectangle()
                    .fill(Theme.hairline)
                    .frame(height: 1)
                    .padding(.vertical, 22)
                if let summary = model.summary {
                    if summary.events == 0 {
                        note("The watcher has no record of this window yet.")
                    } else {
                        content(summary)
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
        case "grouping": return ("Being gathered", Theme.inkSecondary)
        default: return ("No longer in progress", Theme.inkTertiary)
        }
    }

    @ViewBuilder
    private var header: some View {
        let name = (chosen.entry as NSString).lastPathComponent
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

        Text(name.isEmpty ? "Unknown" : name)
            .font(.system(size: 24, weight: .semibold))
            .tracking(-0.4)
            .foregroundColor(Theme.ink)
            .textSelection(.enabled)
            .padding(.top, 16)

        HStack(spacing: 8) {
            Text(model.summary.map(\.entry).flatMap { $0.isEmpty ? nil : $0 } ?? chosen.entry)
                .font(.system(size: 12, design: .monospaced))
                .foregroundColor(Theme.inkSecondary)
                .textSelection(.enabled)
                .lineLimit(2)
            Text("#\(chosen.sid)")
                .font(.system(size: 11.5, design: .monospaced))
                .foregroundColor(Theme.inkTertiary)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Theme.surface)
                .cornerRadius(4)
        }
        .padding(.top, 6)
    }

    @ViewBuilder
    private func content(_ summary: SessionSummary) -> some View {
        let programs = summary.programs.count
        Text("\(summary.events) event\(summary.events == 1 ? "" : "s") from \(programs) program\(programs == 1 ? "" : "s")")
            .font(.system(size: 12.5, weight: .semibold))
            .foregroundColor(Theme.inkSecondary)

        if summary.idle {
            note("Not sent to the judge. macOS started one of its own services here, and it did nothing else on record.")
                .padding(.top, 12)
        }

        if !summary.asked.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                ForEach(summary.asked) { asked in
                    VStack(alignment: .leading, spacing: 4) {
                        Text([asked.agent.isEmpty ? "Asked" : "Asked \(asked.agent)", clock(asked.at)].joined(separator: " · "))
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
            .padding(.top, 14)
        }

        VStack(alignment: .leading, spacing: 12) {
            ForEach(summary.programs) { program in
                card(program)
            }
        }
        .padding(.top, 14)

        Text("This window as the judge reads it. What earlier windows of the session add is not shown: what was asked before, and the judge's notes so far.")
            .font(.system(size: 11.5))
            .foregroundColor(Theme.inkTertiary)
            .lineSpacing(3)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 18)
    }

    private func card(_ program: SessionSummary.Program) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Text(program.name)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(Theme.ink)
                    .textSelection(.enabled)
                Text(program.signer)
                    .font(.system(size: 11))
                    .foregroundColor(program.unsigned ? Theme.amber : Theme.inkTertiary)
                    .lineLimit(1)
                Spacer(minLength: 8)
                Text("\(program.events) event\(program.events == 1 ? "" : "s")")
                    .font(.system(size: 11).monospacedDigit())
                    .foregroundColor(Theme.inkTertiary)
                    .fixedSize()
            }
            if !program.path.isEmpty {
                row("Path", [program.path])
            }
            if !program.parents.isEmpty {
                row("Started by", [program.parents.joined(separator: "  ‹  ")])
            }
            if !program.ran.isEmpty {
                row("Ran", program.ran)
            }
            ForEach(program.files) { files in
                row(files.change.prefix(1).uppercased() + files.change.dropFirst(), files.paths)
            }
            if !program.connected.isEmpty {
                row("Connected to", program.connected)
            }
            if !program.other.isEmpty {
                row("Also", program.other)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface)
        .cornerRadius(10)
        .overlay(RoundedRectangle(cornerRadius: 10).stroke(Theme.hairline, lineWidth: 1))
    }

    /// What it is, and each of them on a line of its own.
    private func row(_ label: String, _ lines: [String]) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkTertiary)
                .frame(width: 92, alignment: .leading)
            VStack(alignment: .leading, spacing: 3) {
                ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.system(size: 12, design: .monospaced))
                        .foregroundColor(Theme.ink)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            Spacer(minLength: 0)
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
