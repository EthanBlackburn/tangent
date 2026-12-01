// report.swift: the app's "This Mac" view. Who touched this Mac's crown
// jewels, as `tangent report --json` counts it from the lake: under each
// jewel's name (Keychain, ~/.ssh, Browser logins, MCP servers) the programs
// that read it and the programs that wrote it, ranked, and last the jewels
// nothing touched. A click on a program is that program's own report: the
// same jewels, counting only what it did, then the hosts it connected to
// and what it ran. No model is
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
        load()
    }

    /// Back to the jewels.
    func close() {
        program = nil
        own = nil
        load()
    }

    func load() {
        asked += 1
        let (mine, bin, last, program) = (asked, tangentBin, range.rawValue, program)
        loading = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["report", "--last", last, "--json"] + (program.map { ["--program", $0] } ?? [])
            let (out, err) = (Pipe(), Pipe())
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = err
            var report: MacReport?
            var own: ProgramReport?
            var failure: String?
            do {
                try proc.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                let said = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                proc.waitUntilExit()
                // a program's own is the report with its name in it
                own = ProgramReport.parse(data)
                if own == nil { report = MacReport.parse(data) }
                if report == nil && own == nil {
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
                    own(program)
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
        .onChange(of: model.range) { _ in model.load() }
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
                    model.close()
                } label: {
                    HStack(spacing: 4) {
                        Image(systemName: "chevron.left")
                            .font(.system(size: 10, weight: .semibold))
                        Text("This Mac")
                            .font(.system(size: 12, weight: .medium))
                    }
                    .foregroundColor(Theme.inkSecondary)
                    .padding(.vertical, 4)
                    .padding(.trailing, 6)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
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

        let jewels = report.jewels.count + report.untouched.count
        HStack(spacing: 10) {
            tile(grouped(jewels), "on this Mac")
            tile(grouped(report.jewels.count), "read or written")
            tile(grouped(report.programs), report.programs == 1 ? "program touched one" : "programs touched them")
        }
        .padding(.top, 18)
    }

    private func tile(_ number: String, _ what: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(number)
                .font(.system(size: 22, weight: .semibold).monospacedDigit())
                .tracking(-0.3)
                .foregroundColor(Theme.ink)
            Text(what)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkSecondary)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.surface)
        .cornerRadius(9)
        .overlay(RoundedRectangle(cornerRadius: 9).stroke(Theme.hairline, lineWidth: 1))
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
                subtitle("What it did\(own.since.map { " since \(sinceWords($0))" } ?? ""), itself and through the programs it ran.")
                // the report's own jewels, counting only this program's doing
                ForEach(own.jewels) { jewel in
                    rule
                    JewelView(jewel: jewel) { model.open($0) }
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
            if !store.isAlive {
                return ("Nothing in this range", "Tangent is paused, and recorded nothing in it. Resume watching, or look further back.")
            }
            return ("Nothing recorded yet", "Tangent has just started. Within a minute this ranks the programs that read your Keychain, your SSH keys and your AI agents' files.")
        }()
        title(head)
        subtitle(body)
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
                RankingRow(row: row, share: CGFloat(row.count) / CGFloat(most), open: open)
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
            }
        }
        .padding(.leading, 40)
    }
}

private struct RankingRow: View {
    let row: ReportRow
    let share: CGFloat
    let open: ((String) -> Void)?
    @State private var hovered = false

    var body: some View {
        let line = HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(row.name)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundColor(Theme.ink)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(width: 190, alignment: .leading)
            Text(row.detail)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkSecondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)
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
