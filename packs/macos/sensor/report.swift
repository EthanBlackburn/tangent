// report.swift: the app's "This Mac" view. Who touched this Mac's crown
// jewels, as `tangent report --json` counts it from the lake: under each
// jewel's name (Keychain, ~/.ssh, Browser logins, MCP servers) the programs
// that read it and the programs that wrote it, ranked, and last the jewels
// nothing touched. A click on a program is that program's own report: under
// the same jewels the files it touched and how often, then the hosts it
// connected to and what it ran. A click on a file is each time it was
// touched, and a click on one of those is the programs from launchd down
// to the one that did it. No model is
// asked, so it has something to say within a minute of Tangent starting,
// and on a Mac where nothing is ever flagged.

import AppKit
import SwiftUI

// MARK: the report, as `tangent report --json` prints it

/// One line of a ranking: a program (or, in a program's own report, a
/// jewel, a host or a program it ran), a word on it, and how often.
struct ReportRow: Identifiable, Equatable {
    let id: Int
    let name: String
    let detail: String
    let count: Int

    static func parse(_ rows: Any?) -> [ReportRow] {
        (rows as? [[String: Any]] ?? []).enumerated().map { n, row in
            ReportRow(
                id: n,
                name: row["name"] as? String ?? "",
                detail: row["detail"] as? String ?? "",
                count: (row["count"] as? NSNumber)?.intValue ?? 0)
        }
    }
}

/// One jewel something touched: who read it and who wrote it, each ranked.
struct ReportJewel: Identifiable, Equatable {
    /// `keys`, `transcripts` or `agents`.
    let kind: String
    let name: String
    let read: [ReportRow]
    let written: [ReportRow]
    /// The files the name stands for here: each one touched, ranked.
    let files: [ReportRow]
    var id: String { name }

    static func parse(_ jewel: [String: Any]) -> ReportJewel {
        ReportJewel(
            kind: jewel["kind"] as? String ?? "",
            name: jewel["name"] as? String ?? "",
            read: ReportRow.parse(jewel["read"]),
            written: ReportRow.parse(jewel["written"]),
            files: ReportRow.parse(jewel["files"]))
    }

    var symbol: String {
        switch kind {
        case "keys": return "key.fill"
        case "transcripts": return "text.bubble.fill"
        case "agents": return "wand.and.stars"
        default: return "circle"
        }
    }
}

/// A jewel that is on this Mac and that nothing touched.
struct UntouchedJewel: Identifiable, Equatable {
    let name: String
    let at: String
    var id: String { at }
}

struct MacReport: Equatable {
    /// The first thing recorded in the range: when the watching it is of began.
    let since: Date?
    let records: Int
    /// The programs that touched a jewel.
    let programs: Int
    let jewels: [ReportJewel]
    let untouched: [UntouchedJewel]

    static func parse(_ data: Data) -> MacReport? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let jewels = obj["jewels"] as? [[String: Any]]
        else { return nil }
        let int = { (key: String) in (obj[key] as? NSNumber)?.intValue ?? 0 }
        return MacReport(
            since: (obj["since"] as? String).flatMap(ISO8601DateFormatter.flexible),
            records: int("records"),
            programs: int("programs"),
            jewels: jewels.map(ReportJewel.parse),
            untouched: (obj["untouched"] as? [[String: Any]] ?? []).map {
                UntouchedJewel(name: $0["name"] as? String ?? "", at: $0["at"] as? String ?? "")
            })
    }
}

/// A part of one program's report after its jewels, ranked: `Network`, `Ran`.
struct ProgramSection: Identifiable, Equatable {
    let title: String
    let rows: [ReportRow]
    var id: String { title }

    var symbol: String {
        title == "Network" ? "network" : "terminal.fill"
    }
}

/// One program's own report, as `tangent report --program` prints it: the
/// report's jewels, counting only what the program did, and then where it
/// connected and what it ran.
struct ProgramReport: Equatable {
    let program: String
    /// Where the program is, and who signed it: which program the name is.
    let path: String
    let signer: String
    let since: Date?
    let jewels: [ReportJewel]
    let sections: [ProgramSection]

    static func parse(_ data: Data) -> ProgramReport? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let program = obj["program"] as? String
        else { return nil }
        return ProgramReport(
            program: program,
            path: obj["path"] as? String ?? "",
            signer: obj["signer"] as? String ?? "",
            since: (obj["since"] as? String).flatMap(ISO8601DateFormatter.flexible),
            jewels: (obj["jewels"] as? [[String: Any]] ?? []).map(ReportJewel.parse),
            sections: (obj["sections"] as? [[String: Any]] ?? []).map {
                ProgramSection(title: $0["title"] as? String ?? "", rows: ReportRow.parse($0["rows"]))
            })
    }
}

/// One time a file was touched, as `tangent report --program --file` gives
/// it: when, how, and the process that did it with everything above it.
struct FileAccess: Identifiable, Equatable {
    /// One program of the chain: the name a person gives it, and where it is.
    struct Link: Equatable {
        let name: String
        let path: String
    }

    let id: Int
    let at: Date?
    /// `read` or `written`.
    let what: String
    /// The process that did it.
    let by: String
    /// What it was run with, where the record says.
    let command: String
    let pid: Int?
    /// The process first, then each program above it, up to launchd.
    let chain: [Link]
}

/// Every time one program touched one file, the latest first.
struct FileTimes: Equatable {
    let program: String
    let file: String
    /// How many there were: more than `times`, in a long range.
    let total: Int
    let times: [FileAccess]

    static func parse(_ data: Data) -> FileTimes? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let program = obj["program"] as? String,
              let file = obj["file"] as? String,
              let times = obj["times"] as? [[String: Any]]
        else { return nil }
        return FileTimes(
            program: program,
            file: file,
            total: (obj["total"] as? NSNumber)?.intValue ?? times.count,
            times: times.enumerated().map { n, time in
                FileAccess(
                    id: n,
                    at: (time["ts"] as? String).flatMap(ISO8601DateFormatter.flexible),
                    what: time["what"] as? String ?? "",
                    by: time["by"] as? String ?? "",
                    command: time["command"] as? String ?? "",
                    pid: (time["pid"] as? NSNumber)?.intValue,
                    chain: (time["chain"] as? [[String: Any]] ?? []).map {
                        FileAccess.Link(name: $0["name"] as? String ?? "", path: $0["path"] as? String ?? "")
                    })
            })
    }
}

/// How far back the report reaches, as `--last` takes it.
enum ReportRange: String, CaseIterable {
    case hour = "1h"
    case day = "1d"
    case week = "7d"

    var label: String {
        switch self {
        case .hour: return "Hour"
        case .day: return "Day"
        case .week: return "Week"
        }
    }
}

/// Runs `tangent report` and keeps what it last said: the jewels' report,
/// and one program's own while that program is being looked at. Each is
/// asked for when it is shown, when the range changes, and each half minute
/// while Tangent's window is open on it.
final class ReportModel: ObservableObject {
    @Published var report: MacReport?
    @Published var range: ReportRange = .day
    /// The program whose own report is shown in the jewels' place.
    @Published var program: String?
    @Published var own: ProgramReport?
    /// The file of that program's whose times are shown in its report's
    /// place, and the one of those times whose programs are shown in theirs.
    @Published var file: String?
    @Published var times: FileTimes?
    @Published var access: FileAccess?
    /// Why the last asking gave none: the command's own words.
    @Published var failure: String?
    @Published var loading = false
    private let tangentBin: String
    private var asked = 0

    init(tangentBin: String) {
        self.tangentBin = tangentBin
    }

    /// Shows one program's own report.
    func open(_ program: String) {
        self.program = program
        own = nil
        (file, times, access) = (nil, nil, nil)
        load()
    }

    /// Back to the jewels.
    func close() {
        program = nil
        own = nil
        (file, times, access) = (nil, nil, nil)
        load()
    }

    /// Shows each time the program touched one of its files.
    func openFile(_ file: String) {
        self.file = file
        (times, access) = (nil, nil)
        load()
    }

    /// Back to the program's files.
    func closeFile() {
        (file, times, access) = (nil, nil, nil)
        load()
    }

    /// One step back from wherever this is: a time's programs, a file's
    /// times, a program's report.
    func back() {
        if access != nil {
            access = nil
        } else if file != nil {
            closeFile()
        } else {
            close()
        }
    }

    func load() {
        asked += 1
        let (mine, bin, last, program, file) = (asked, tangentBin, range.rawValue, program, file)
        loading = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["report", "--last", last, "--json"]
                + (program.map { ["--program", $0] } ?? [])
                + (program != nil ? file.map { ["--file", $0] } ?? [] : [])
            let (out, err) = (Pipe(), Pipe())
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = err
            var report: MacReport?
            var own: ProgramReport?
            var times: FileTimes?
            var failure: String?
            do {
                try proc.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                let said = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                proc.waitUntilExit()
                // a file's times have its name in them, and a program's own
                // is the report with the program's
                times = FileTimes.parse(data)
                if times == nil { own = ProgramReport.parse(data) }
                if times == nil && own == nil { report = MacReport.parse(data) }
                if report == nil && own == nil && times == nil {
                    let why = said.trimmingCharacters(in: .whitespacesAndNewlines)
                    failure = why.isEmpty ? "`tangent report` gave no report." : String(why.suffix(400))
                }
            } catch {
                failure = "\(bin) could not be started: \(error.localizedDescription)"
            }
            DispatchQueue.main.async {
                // the answer to the last question asked, not to one before it
                guard let self, mine == self.asked else { return }
                self.loading = false
                self.failure = failure
                if let report { self.report = report }
                if let own { self.own = own }
                if let times {
                    self.times = times
                    // the one being looked at, as it is now: the times are
                    // counted again each half minute
                    if let shown = self.access {
                        self.access = times.times.first { $0.at == shown.at && $0.pid == shown.pid && $0.by == shown.by } ?? shown
                    }
                }
            }
        }
    }
}

// MARK: This Mac

/// `3930` as it is read: `3,930`.
private func grouped(_ n: Int) -> String {
    let f = NumberFormatter()
    f.numberStyle = .decimal
    return f.string(from: NSNumber(value: n)) ?? "\(n)"
}

/// When the watching began, as a person says it: `7:15 AM` today, and with
/// its day before that.
private func sinceWords(_ date: Date, now: Date = Date()) -> String {
    let f = DateFormatter()
    f.locale = Locale.current
    if Calendar.current.isDate(date, inSameDayAs: now) {
        f.dateFormat = DateFormatter.dateFormat(fromTemplate: "jmm", options: 0, locale: f.locale)
        return f.string(from: date)
    }
    f.dateFormat = DateFormatter.dateFormat(fromTemplate: "EEE jmm", options: 0, locale: f.locale)
    return f.string(from: date)
}

struct ReportStage: View {
    @ObservedObject var store: TangentStore
    @ObservedObject var model: ReportModel
    private let again = Timer.publish(every: 30, on: .main, in: .common).autoconnect()

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                header
                if let program = model.program {
                    if let access = model.access, let file = model.file {
                        tree(program, file, access)
                    } else if let file = model.file {
                        times(program, file)
                    } else {
                        own(program)
                    }
                } else if let report = model.report, report.records > 0 {
                    summary(report)
                    ForEach(report.jewels) { jewel in
                        rule
                        JewelView(jewel: jewel) { model.open($0) }
                    }
                    if !report.untouched.isEmpty {
                        rule
                        UntouchedView(jewels: report.untouched)
                    }
                    footnote("Click a program for what it did and where it connected. Counted from the log Tangent keeps on this Mac, against the macos pack's list of what is worth taking. No model read it, and none of it left this Mac.")
                } else {
                    nothingYet
                }
            }
            .frame(maxWidth: 640, alignment: .leading)
            .padding(.horizontal, 36)
            .padding(.top, 34)
            .padding(.bottom, 32)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .onAppear { model.load() }
        .onReceive(again) { _ in
            // counted again only while there is somebody to read it
            if NSApp.windows.contains(where: { $0.isVisible && $0.title == "Tangent" }) { model.load() }
        }
        .onChange(of: model.range) { model.load() }
    }

    private var rule: some View {
        Rectangle()
            .fill(Theme.hairline)
            .frame(height: 1)
            .padding(.vertical, 22)
    }

    private func footnote(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 11.5))
            .foregroundColor(Theme.inkTertiary)
            .lineSpacing(3)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 28)
    }

    private var header: some View {
        HStack(spacing: 10) {
            if model.program != nil {
                Button {
                    model.back()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 10, weight: .semibold))
                        // where back goes: the page this one was opened from
                        Text(model.access != nil
                            ? ((model.file ?? "") as NSString).lastPathComponent
                            : (model.file != nil ? (model.program ?? "") : "This Mac"))
                            .font(.system(size: 12, weight: .medium))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .foregroundColor(Theme.inkSecondary)
                    .padding(.vertical, 4)
                    .padding(.trailing, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .clickable()
                .keyboardShortcut(.cancelAction)
            } else {
                Text("THIS MAC")
                    .font(.system(size: 10.5, weight: .semibold))
                    .tracking(0.6)
                    .foregroundColor(Theme.inkSecondary)
            }
            if model.loading && (model.report != nil || model.program != nil) {
                ProgressView()
                    .controlSize(.mini)
                    .scaleEffect(0.8)
            }
            Spacer()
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
                            .background(chosen ? Theme.canvas : Color.clear)
                            .cornerRadius(5)
                            .shadow(color: .black.opacity(chosen ? 0.10 : 0), radius: 1, y: 0.5)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .clickable()
                }
            }
            .padding(2)
            .background(Theme.surface)
            .cornerRadius(7)
            .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.hairline, lineWidth: 1))
        }
    }

    private func title(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 24, weight: .semibold))
            .tracking(-0.4)
            .foregroundColor(Theme.ink)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 16)
    }

    private func subtitle(_ text: String) -> some View {
        Text(text)
            .font(.system(size: 13.5))
            .foregroundColor(Theme.inkSecondary)
            .lineSpacing(4)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 6)
    }

    @ViewBuilder
    private func summary(_ report: MacReport) -> some View {
        title(report.since.map { "Your crown jewels since \(sinceWords($0))" } ?? "Your crown jewels")
    }

    /// One program's own report: what it touched, where it connected, and
    /// what it ran.
    @ViewBuilder
    private func own(_ program: String) -> some View {
        title(program)
        if let own = model.own, own.program == program {
            if !own.path.isEmpty {
                Text([own.path, own.signer.isEmpty ? nil : "Signed by \(own.signer)"].compactMap { $0 }.joined(separator: "  ·  "))
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundColor(Theme.inkSecondary)
                    .textSelection(.enabled)
                    .padding(.top, 6)
            }
            if own.jewels.isEmpty && own.sections.isEmpty {
                subtitle("Nothing is recorded of it in this range.")
            } else {
                subtitle("The files it touched\(own.since.map { " since \(sinceWords($0))" } ?? ""), itself and through the programs it ran. Click one for each time.")
                // the report's own jewels, and under each the files of it
                // this program touched: what it did, not who else did
                ForEach(own.jewels) { jewel in
                    rule
                    Heading(symbol: jewel.symbol, title: jewel.name)
                    Ranking(label: jewel.files.count == 1 ? "File" : "Files", rows: jewel.files, files: true) { model.openFile($0) }
                        .padding(.top, 10)
                }
                ForEach(own.sections) { section in
                    rule
                    Heading(symbol: section.symbol, title: section.title)
                    // a program it ran has a report of its own
                    Ranking(label: nil, rows: section.rows, open: section.title == "Ran" ? { model.open($0) } : nil)
                        .padding(.top, 10)
                }
                footnote("`tangent report --program \"\(program)\"` prints the same in a terminal.")
            }
        } else if let failure = model.failure {
            subtitle(failure)
        } else {
            subtitle("Counting what it did.")
        }
    }

    /// One file of a program's report: each time it was touched, the latest
    /// first, with the process that did it.
    @ViewBuilder
    private func times(_ program: String, _ file: String) -> some View {
        path(file)
        if let times = model.times, times.program == program, times.file == file {
            if times.times.isEmpty {
                subtitle("Nothing is recorded of \(program) touching it in this range.")
            } else {
                let latest = times.total > times.times.count ? " The latest \(grouped(times.times.count)) of them." : ""
                subtitle("\(program) touched it \(grouped(times.total)) \(times.total == 1 ? "time" : "times"), itself or through the programs it ran.\(latest) Click one for the programs behind it.")
                HStack(spacing: 12) {
                    Text("WHEN")
                        .frame(width: 132, alignment: .leading)
                    Text("HOW")
                        .frame(width: 58, alignment: .leading)
                    Text("BY")
                    Spacer()
                }
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(0.5)
                .foregroundColor(Theme.inkTertiary)
                .padding(.horizontal, 10)
                .padding(.top, 22)
                .padding(.bottom, 4)
                VStack(spacing: 2) {
                    ForEach(times.times) { access in
                        TimeRow(access: access) { model.access = access }
                    }
                }
                footnote("`tangent report --program \"\(program)\" --file \(file)` prints the same in a terminal.")
            }
        } else if let failure = model.failure {
            subtitle(failure)
        } else {
            subtitle("Finding each time.")
        }
    }

    /// One time a file was touched: the programs from launchd down to the
    /// one that did it, each run by the one above it.
    @ViewBuilder
    private func tree(_ program: String, _ file: String, _ access: FileAccess) -> some View {
        title("\(access.by) \(access.what == "written" ? "wrote" : "read") it")
        Text(file)
            .font(.system(size: 12, design: .monospaced))
            .foregroundColor(Theme.inkSecondary)
            .textSelection(.enabled)
            .padding(.top, 6)
        subtitle([access.at.map(whenWords), access.pid.map { "process \($0)" }].compactMap { $0 }.joined(separator: "  ·  "))
        rule
        // from the top down: each is run by the one above it
        let down = Array(access.chain.reversed())
        // the program this page is under: the nearest one of its name above
        // the process, which is the last of them from the top
        let under = down.lastIndex { $0.name == program }
        VStack(alignment: .leading, spacing: 0) {
            ForEach(Array(down.enumerated()), id: \.offset) { depth, link in
                TreeRow(
                    link: link,
                    depth: depth,
                    last: depth == down.count - 1,
                    mark: depth == down.count - 1
                        ? (access.what == "written" ? "wrote the file" : "read the file")
                        : (depth == under ? "the program you are looking at" : nil),
                    command: depth == down.count - 1 ? access.command : "")
            }
        }
        footnote("Each program was run by the one above it. A shell (zsh, sh) is how one program runs another.")
    }

    /// A file's path as a page's name.
    private func path(_ file: String) -> some View {
        Text(file)
            .font(.system(size: 19, weight: .semibold, design: .monospaced))
            .tracking(-0.3)
            .foregroundColor(Theme.ink)
            .textSelection(.enabled)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 16)
    }

    /// Before there is a report, or a record in it: said for what it is.
    @ViewBuilder
    private var nothingYet: some View {
        let (head, body): (String, String) = {
            if let failure = model.failure, model.report == nil {
                return ("The report could not be read", failure)
            }
            if model.report == nil {
                return ("Reading the log", "Counting who touched what.")
            }
            if let step = store.setupStep {
                return ("Nothing recorded yet", "Tangent starts watching once \(step.awaited).")
            }
            if !store.isAlive {
                return ("Nothing in this range", "Tangent is paused, and recorded nothing in it. Resume watching, or look further back.")
            }
            return ("Nothing recorded yet", "Tangent has just started. Within a minute this ranks the programs that read your Keychain, your SSH keys and your AI agents' files.")
        }()
        title(head)
        subtitle(body)
    }
}

/// When a file was touched, to the second: the time today, and its day
/// with it before that.
private func whenWords(_ date: Date) -> String {
    let f = DateFormatter()
    f.locale = Locale.current
    let day = Calendar.current.isDateInToday(date) ? "" : "EEE d MMM "
    f.dateFormat = DateFormatter.dateFormat(fromTemplate: day + "jmmss", options: 0, locale: f.locale)
    return f.string(from: date)
}

/// One time a file was touched: when, how, and the process that did it
/// with what it was run with. It opens the programs behind it.
private struct TimeRow: View {
    let access: FileAccess
    let open: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: open) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(access.at.map(whenWords) ?? "")
                    .font(.system(size: 12, weight: .medium).monospacedDigit())
                    .foregroundColor(Theme.ink)
                    .frame(width: 132, alignment: .leading)
                Text(access.what)
                    .font(.system(size: 11.5, weight: access.what == "written" ? .semibold : .regular))
                    .foregroundColor(access.what == "written" ? Theme.amber : Theme.inkSecondary)
                    .frame(width: 58, alignment: .leading)
                Text(access.by)
                    .font(.system(size: 12.5, weight: .medium))
                    .foregroundColor(Theme.ink)
                    .lineLimit(1)
                Text(access.command)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(Theme.inkTertiary)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundColor(hovered ? Theme.inkSecondary : Theme.inkTertiary.opacity(0.6))
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(hovered ? Theme.surfaceHover : Theme.surface)
            .cornerRadius(5)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .clickable()
        .onHover { hovered = $0 }
    }
}

/// One program of the tree behind a time: under the one that ran it, with
/// what it is to the page said beside it where it is something.
private struct TreeRow: View {
    let link: FileAccess.Link
    let depth: Int
    let last: Bool
    let mark: String?
    let command: String

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            // the line down from the one above
            Text(depth == 0 ? "" : "\u{2514}")
                .font(.system(size: 13, design: .monospaced))
                .foregroundColor(Theme.inkTertiary)
                .frame(width: 14, alignment: .leading)
                .padding(.leading, CGFloat(max(depth - 1, 0)) * 18)
            VStack(alignment: .leading, spacing: 2) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(link.name)
                        .font(.system(size: 13, weight: last || mark != nil ? .semibold : .medium))
                        .foregroundColor(Theme.ink)
                    if let mark {
                        Text(mark)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(last ? Theme.primaryBtnFg : Theme.inkSecondary)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 2)
                            .background(last ? Theme.primaryBtnBg : Theme.surfaceHover)
                            .clipShape(Capsule())
                    }
                }
                Text(command.isEmpty ? link.path : "\(link.path) \(command)")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundColor(Theme.inkSecondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
            Spacer(minLength: 0)
        }
        .padding(.vertical, 6)
    }
}

/// A section's heading: its icon, and a name short enough to need no reading.
private struct Heading: View {
    let symbol: String
    let title: String

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: symbol)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundColor(Theme.ink)
                .frame(width: 28, height: 28)
                .background(Theme.surface)
                .cornerRadius(7)
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.hairline, lineWidth: 1))
            Text(title)
                .font(.system(size: 17, weight: .semibold, design: title.hasPrefix("~") || title.hasPrefix(".") ? .monospaced : .default))
                .tracking(-0.25)
                .foregroundColor(Theme.ink)
                .textSelection(.enabled)
        }
    }
}

/// The files a jewel's name stands for, as its heading shows them when
/// pointed at: each one touched, the most often first.
struct JewelFiles: View {
    let files: [ReportRow]
    private static let shown = 12

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack {
                Text(files.count == 1 ? "1 FILE TOUCHED" : "\(files.count) FILES TOUCHED")
                Spacer(minLength: 24)
                Text("TIMES")
            }
            .font(.system(size: 9.5, weight: .semibold))
            .tracking(0.5)
            .foregroundColor(Theme.inkTertiary)
            .padding(.bottom, 2)
            ForEach(files.prefix(Self.shown)) { file in
                HStack(alignment: .firstTextBaseline, spacing: 16) {
                    Text(file.name)
                        .font(.system(size: 11.5, design: .monospaced))
                        .foregroundColor(Theme.ink)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 8)
                    Text(grouped(file.count))
                        .font(.system(size: 11.5, weight: .medium).monospacedDigit())
                        .foregroundColor(Theme.inkSecondary)
                }
            }
            if files.count > Self.shown {
                Text("and \(files.count - Self.shown) more")
                    .font(.system(size: 11.5))
                    .foregroundColor(Theme.inkTertiary)
            }
        }
        .padding(14)
        .frame(width: 460, alignment: .leading)
    }
}

/// One jewel: its name, who read it, and who wrote it. Pointing at the
/// name shows the files it stands for.
private struct JewelView: View {
    let jewel: ReportJewel
    let open: (String) -> Void
    @State private var pointed = false
    @State private var shown = false

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Heading(symbol: jewel.symbol, title: jewel.name)
                .contentShape(Rectangle())
                .onHover { inside in
                    pointed = inside
                    // not for a pointer on its way past
                    DispatchQueue.main.asyncAfter(deadline: .now() + (inside ? 0.2 : 0.1)) {
                        if pointed == inside { shown = inside && !jewel.files.isEmpty }
                    }
                }
                .popover(isPresented: $shown, arrowEdge: .trailing) {
                    JewelFiles(files: jewel.files)
                }
            if !jewel.read.isEmpty {
                Ranking(label: "Read by", rows: jewel.read, open: open)
                    .padding(.top, 10)
            }
            if !jewel.written.isEmpty {
                Ranking(label: "Written by", rows: jewel.written, open: open)
                    .padding(.top, jewel.read.isEmpty ? 10 : 14)
            }
        }
    }
}

/// A ranking: its rows, the most often first, a bar behind each as long as
/// its share of the first. A row opens its program's own report when the
/// ranking is of programs.
private struct Ranking: View {
    let label: String?
    let rows: [ReportRow]
    /// Whether the rows are files: a path is given the room, and set as one.
    var files = false
    let open: ((String) -> Void)?
    @State private var all = false
    private static let shown = 5

    var body: some View {
        let most = max(rows.first?.count ?? 1, 1)
        VStack(alignment: .leading, spacing: 2) {
            if let label {
                HStack {
                    Text(label.uppercased())
                    Spacer()
                    Text("TIMES")
                }
                .font(.system(size: 9.5, weight: .semibold))
                .tracking(0.5)
                .foregroundColor(Theme.inkTertiary)
                .padding(.horizontal, 10)
                .padding(.bottom, 2)
            }
            ForEach(all ? rows : Array(rows.prefix(Self.shown))) { row in
                RankingRow(row: row, share: CGFloat(row.count) / CGFloat(most), file: files, open: open)
            }
            if rows.count > Self.shown {
                Button {
                    withAnimation(.easeOut(duration: 0.15)) { all.toggle() }
                } label: {
                    Text(all ? "Show fewer" : "Show all \(rows.count)")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(Theme.inkSecondary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .clickable()
            }
        }
        .padding(.leading, 40)
    }
}

private struct RankingRow: View {
    let row: ReportRow
    let share: CGFloat
    var file = false
    let open: ((String) -> Void)?
    @State private var hovered = false

    var body: some View {
        let line = HStack(alignment: .firstTextBaseline, spacing: 12) {
            // a program's name is short and what is said of it is not; a
            // file's path is long and what is said of it is a word or two
            Text(row.name)
                .font(.system(size: file ? 12 : 12.5, weight: .medium, design: file ? .monospaced : .default))
                .foregroundColor(Theme.ink)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(width: file ? nil : 190, alignment: .leading)
                .frame(maxWidth: file ? .infinity : nil, alignment: .leading)
            Text(row.detail)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkSecondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(width: file ? 112 : nil, alignment: .leading)
                .frame(maxWidth: file ? nil : .infinity, alignment: .leading)
            Text(grouped(row.count))
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundColor(Theme.ink)
            if open != nil {
                Image(systemName: "chevron.right")
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundColor(hovered ? Theme.inkSecondary : Theme.inkTertiary.opacity(0.6))
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
            GeometryReader { geo in
                RoundedRectangle(cornerRadius: 5)
                    .fill(hovered && open != nil ? Theme.surfaceHover : Theme.surface)
                    .frame(width: max(geo.size.width * share, 4))
            }
        )
        .contentShape(Rectangle())
        .help(row.detail.isEmpty ? row.name : "\(row.name): \(row.detail)")
        if let open {
            Button { open(row.name) } label: { line }
                .buttonStyle(.plain)
                .clickable()
                .onHover { hovered = $0 }
        } else {
            line.textSelection(.enabled)
        }
    }
}

/// The jewels nothing touched: each by name, and where it is kept when the
/// name is not the place.
private struct UntouchedView: View {
    let jewels: [UntouchedJewel]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Theme.emerald)
                    .frame(width: 28, height: 28)
                    .background(Theme.emerald.opacity(0.10))
                    .cornerRadius(7)
                Text("Untouched")
                    .font(.system(size: 17, weight: .semibold))
                    .tracking(-0.25)
                    .foregroundColor(Theme.ink)
            }
            VStack(spacing: 2) {
                ForEach(jewels) { jewel in
                    let placed = jewel.name == jewel.at
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text(jewel.name)
                            .font(.system(size: 12.5, weight: .medium, design: placed ? .monospaced : .default))
                            .foregroundColor(Theme.ink)
                            .lineLimit(1)
                            .frame(width: 190, alignment: .leading)
                        Text(placed ? "" : jewel.at)
                            .font(.system(size: 11.5, design: .monospaced))
                            .foregroundColor(Theme.inkSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .textSelection(.enabled)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                }
            }
            .padding(.top, 10)
            .padding(.leading, 40)
        }
    }
}
