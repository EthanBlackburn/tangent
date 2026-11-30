// report.swift: the app's "This Mac" view. Who touched this Mac's crown
// jewels, as `tangent report --json` counts it from the lake: for the login
// Keychain, the SSH keys, a browser's passwords, an AI agent's files, the
// programs that opened or changed each, and the jewels nothing opened. No
// model is asked, so it has something to say within a minute of Tangent
// starting, and on a Mac where nothing is ever flagged.

import AppKit
import SwiftUI

// MARK: the report, as `tangent report --json` prints it

struct ReportRow: Identifiable, Equatable {
    let id: Int
    let name: String
    let detail: String
    let count: Int
}

/// One jewel something touched, and the programs that did.
struct ReportFact: Identifiable, Equatable {
    /// `keys`, `transcripts` or `agents`.
    let kind: String
    let jewel: String
    let headline: String
    let note: String
    let rows: [ReportRow]
    var id: String { jewel }

    var symbol: String {
        switch kind {
        case "keys": return "key.fill"
        case "transcripts": return "text.bubble.fill"
        case "agents": return "wand.and.stars"
        default: return "circle"
        }
    }
}

/// A jewel that is on this Mac and that nothing opened.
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
    let facts: [ReportFact]
    let untouched: [UntouchedJewel]

    static func parse(_ data: Data) -> MacReport? {
        guard let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        let int = { (key: String, of: [String: Any]) in (of[key] as? NSNumber)?.intValue ?? 0 }
        let facts = (obj["facts"] as? [[String: Any]] ?? []).map { fact in
            ReportFact(
                kind: fact["kind"] as? String ?? "",
                jewel: fact["jewel"] as? String ?? "",
                headline: fact["headline"] as? String ?? "",
                note: fact["note"] as? String ?? "",
                rows: (fact["rows"] as? [[String: Any]] ?? []).enumerated().map { n, row in
                    ReportRow(
                        id: n,
                        name: row["name"] as? String ?? "",
                        detail: row["detail"] as? String ?? "",
                        count: int("count", row))
                })
        }
        return MacReport(
            since: (obj["since"] as? String).flatMap(ISO8601DateFormatter.flexible),
            records: int("records", obj),
            programs: int("programs", obj),
            facts: facts,
            untouched: (obj["untouched"] as? [[String: Any]] ?? []).map {
                UntouchedJewel(name: $0["name"] as? String ?? "", at: $0["at"] as? String ?? "")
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

/// Runs `tangent report` and keeps what it last said. The report is asked
/// for when the view is shown, when the range changes, and each half minute
/// while Tangent's window is open on it.
final class ReportModel: ObservableObject {
    @Published var report: MacReport?
    @Published var range: ReportRange = .day
    /// Why the last asking gave none: the command's own words.
    @Published var failure: String?
    @Published var loading = false
    private let tangentBin: String
    private var asked = 0

    init(tangentBin: String) {
        self.tangentBin = tangentBin
    }

    func load() {
        asked += 1
        let (mine, bin, last) = (asked, tangentBin, range.rawValue)
        loading = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["report", "--last", last, "--json"]
            let (out, err) = (Pipe(), Pipe())
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = err
            var report: MacReport?
            var failure: String?
            do {
                try proc.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                let said = String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                proc.waitUntilExit()
                report = MacReport.parse(data)
                if report == nil {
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
                if let report = model.report, report.records > 0 {
                    summary(report)
                    ForEach(report.facts) { fact in
                        rule
                        FactView(fact: fact)
                    }
                    if !report.untouched.isEmpty {
                        rule
                        UntouchedView(jewels: report.untouched)
                    }
                    Text("Counted from the log Tangent keeps on this Mac, against the macos pack's list of what is worth taking. No model read it, and none of it left this Mac. `tangent report` prints the same in a terminal.")
                        .font(.system(size: 11.5))
                        .foregroundColor(Theme.inkTertiary)
                        .lineSpacing(3)
                        .fixedSize(horizontal: false, vertical: true)
                        .padding(.top, 28)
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
            .padding(.vertical, 24)
    }

    private var header: some View {
        HStack(spacing: 10) {
            Text("THIS MAC")
                .font(.system(size: 10.5, weight: .semibold))
                .tracking(0.6)
                .foregroundColor(Theme.inkSecondary)
            if model.loading && model.report != nil {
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

    @ViewBuilder
    private func summary(_ report: MacReport) -> some View {
        Text(report.since.map { "Who touched your crown jewels since \(sinceWords($0))" } ?? "Who touched your crown jewels")
            .font(.system(size: 24, weight: .semibold))
            .tracking(-0.4)
            .foregroundColor(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, 16)

        let jewels = report.facts.count + report.untouched.count
        HStack(spacing: 10) {
            tile(grouped(jewels), jewels == 1 ? "crown jewel on this Mac" : "crown jewels on this Mac")
            tile(grouped(report.facts.count), "opened or changed")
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

    /// Before there is a report, or a record in it: said for what it is.
    private var nothingYet: some View {
        let (title, body): (String, String) = {
            if let failure = model.failure, model.report == nil {
                return ("The report could not be read", failure)
            }
            if model.report == nil {
                return ("Reading the log", "Counting what this Mac has done.")
            }
            if !store.isAlive {
                return ("Nothing in this range", "Tangent is paused, and recorded nothing in it. Resume watching, or look further back.")
            }
            return ("Nothing recorded yet", "Tangent has just started. Within a minute this says which programs open your login Keychain, your SSH keys and your AI agents' files.")
        }()
        return VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.system(size: 24, weight: .semibold))
                .tracking(-0.4)
                .foregroundColor(Theme.ink)
            Text(body)
                .font(.system(size: 13.5))
                .foregroundColor(Theme.inkSecondary)
                .lineSpacing(4)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.top, 16)
    }
}

/// One fact: its sentence, what qualifies it, and the programs it counted,
/// each with a bar as long as its share of the largest.
private struct FactView: View {
    let fact: ReportFact
    @State private var all = false
    private static let shown = 5

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: fact.symbol)
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Theme.ink)
                    .frame(width: 28, height: 28)
                    .background(Theme.surface)
                    .cornerRadius(7)
                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(Theme.hairline, lineWidth: 1))
                VStack(alignment: .leading, spacing: 4) {
                    Text(fact.headline)
                        .font(.system(size: 17, weight: .semibold))
                        .tracking(-0.25)
                        .foregroundColor(Theme.ink)
                        .textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                    if !fact.note.isEmpty {
                        Text(fact.note)
                            .font(.system(size: 13))
                            .foregroundColor(Theme.inkSecondary)
                            .lineSpacing(3)
                            .textSelection(.enabled)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }

            let most = max(fact.rows.map(\.count).max() ?? 1, 1)
            VStack(spacing: 2) {
                HStack {
                    Spacer()
                    Text("TIMES")
                        .font(.system(size: 9.5, weight: .semibold))
                        .tracking(0.5)
                        .foregroundColor(Theme.inkTertiary)
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 2)
                ForEach(all ? fact.rows : Array(fact.rows.prefix(Self.shown))) { row in
                    FactRow(row: row, share: CGFloat(row.count) / CGFloat(most))
                }
            }
            .padding(.top, 14)
            .padding(.leading, 40)

            if fact.rows.count > Self.shown {
                Button {
                    withAnimation(.easeOut(duration: 0.15)) { all.toggle() }
                } label: {
                    Text(all ? "Show fewer" : "Show all \(fact.rows.count)")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(Theme.inkSecondary)
                        .padding(.vertical, 5)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .padding(.leading, 50)
                .padding(.top, 4)
            }
        }
    }
}

/// The jewels nothing opened: each by name, with where it is kept.
private struct UntouchedView: View {
    let jewels: [UntouchedJewel]

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Theme.emerald)
                    .frame(width: 28, height: 28)
                    .background(Theme.emerald.opacity(0.10))
                    .cornerRadius(7)
                VStack(alignment: .leading, spacing: 4) {
                    Text(jewels.count == 1 ? "Nothing opened this one" : "Nothing opened these \(jewels.count)")
                        .font(.system(size: 17, weight: .semibold))
                        .tracking(-0.25)
                        .foregroundColor(Theme.ink)
                    Text("They are on this Mac, and no program read or wrote them.")
                        .font(.system(size: 13))
                        .foregroundColor(Theme.inkSecondary)
                }
            }
            VStack(spacing: 2) {
                ForEach(jewels) { jewel in
                    HStack(alignment: .firstTextBaseline, spacing: 12) {
                        Text(jewel.name.prefix(1).uppercased() + jewel.name.dropFirst())
                            .font(.system(size: 12.5, weight: .medium))
                            .foregroundColor(Theme.ink)
                            .lineLimit(1)
                            .frame(width: 190, alignment: .leading)
                        Text(jewel.at)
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
            .padding(.top, 12)
            .padding(.leading, 40)
        }
    }
}

private struct FactRow: View {
    let row: ReportRow
    let share: CGFloat

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(row.name)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundColor(Theme.ink)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(width: 150, alignment: .leading)
            Text(row.detail)
                .font(.system(size: 11.5))
                .foregroundColor(Theme.inkSecondary)
                .lineLimit(1)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
            Text(grouped(row.count))
                .font(.system(size: 12, weight: .medium).monospacedDigit())
                .foregroundColor(Theme.ink)
        }
        .textSelection(.enabled)
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
            GeometryReader { geo in
                RoundedRectangle(cornerRadius: 5)
                    .fill(Theme.surface)
                    .frame(width: max(geo.size.width * share, 4))
            }
        )
        .help(row.detail.isEmpty ? row.name : "\(row.name): \(row.detail)")
    }
}
