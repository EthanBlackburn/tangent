// harness: the app's window, drawn to PNGs by a list of steps, and never shown.
//   render WATCHDIR TANGENT STEPS [HEIGHT]
// A step a line: tab NAME | overview | alert TEXT | group NAME | judged TEXT |
// closejudged | report | program TEXT | closeprogram | status DIR | wait SECONDS |
// click X,Y | move X,Y | dump | shot FILE
import SwiftUI
let hDir = CommandLine.arguments[1]
let hBin = CommandLine.arguments[2]
let hSteps = try! String(contentsOfFile: CommandLine.arguments[3], encoding: .utf8)
let hTall = CommandLine.arguments.count > 4 ? CGFloat(Double(CommandLine.arguments[4]) ?? 600) : 600
let hWide = CommandLine.arguments.count > 5 ? CGFloat(Double(CommandLine.arguments[5]) ?? 920) : 920
let hStore = TangentStore(watchDir: hDir, tangentBin: hBin)
/// A status as the app read it while its watch ran: the file's, with this
/// process as the watch's, since the app asks whether that one is alive.
func hStatus(_ dir: String) -> WatchStatus? {
    let from = (dir as NSString).appendingPathComponent("status.json")
    guard let data = try? Data(contentsOf: URL(fileURLWithPath: from)),
          var doc = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
    doc["pid"] = Int(getpid())
    let tmp = NSTemporaryDirectory() + "tangent-demo-status-\(getpid())"
    try? FileManager.default.createDirectory(atPath: tmp, withIntermediateDirectories: true)
    try? JSONSerialization.data(withJSONObject: doc).write(to: URL(fileURLWithPath: tmp + "/status.json"))
    return WatchStatus.load(from: tmp)
}
hStore.status = hStatus(hDir)
hStore.events = loadFlaggedHistory(in: hDir)
_ = NSApplication.shared
NSApp.appearance = NSAppearance(named: .aqua)
let hSize = NSRect(x: 0, y: 0, width: hWide, height: hTall)
let hHost = NSHostingView(rootView: TangentAppView(store: hStore).frame(width: hWide, height: hTall))
hHost.frame = hSize
let hWindow = NSWindow(contentRect: hSize, styleMask: [.borderless], backing: .buffered, defer: false)
hWindow.contentView = hHost
hHost.layoutSubtreeIfNeeded()
func hWait(_ s: Double) { RunLoop.main.run(until: Date().addingTimeInterval(s)) }
func hMouse(_ kind: NSEvent.EventType, _ x: Double, _ y: Double) {
    let point = NSPoint(x: x, y: Double(hTall) - y)
    let event = NSEvent.mouseEvent(with: kind, location: point, modifierFlags: [], timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: hWindow.windowNumber, context: nil, eventNumber: 0, clickCount: kind == .mouseMoved ? 0 : 1, pressure: kind == .mouseMoved ? 0 : 1)!
    hWindow.sendEvent(event)
}
hWait(2)
for raw in hSteps.split(separator: "\n") {
    let line = raw.trimmingCharacters(in: .whitespaces)
    if line.isEmpty || line.hasPrefix("#") { continue }
    let word = String(line.split(separator: " ")[0])
    let rest = String(line.dropFirst(word.count)).trimmingCharacters(in: .whitespaces)
    switch word {
    case "tab":
        if let tab = AppTab.allCases.first(where: { "\($0)" == rest }) { hStore.selectedTab = tab }
    case "overview": hStore.showOverview()
    case "alert":
        if let entry = hStore.events.first(where: { ($0.subject + " " + $0.summary + " " + $0.finding).localizedCaseInsensitiveContains(rest) }) { hStore.open(entry) }
        else { print("no alert has:", rest) }
    case "group":
        hStore.flow.group = FlowGroup.allCases.first(where: { "\($0)" == rest })
    case "judged":
        if let s = hStore.flow.judged.first(where: { ($0.name + " " + $0.entry + " " + $0.assessment).localizedCaseInsensitiveContains(rest) }) { hStore.choose(s) }
        else { print("no judged session has:", rest) }
    case "closejudged": hStore.closeJudged()
    case "report": hStore.report.load()
    case "program": hStore.report.open(rest)
    case "closeprogram": hStore.report.close()
    case "status":
        hStore.status = hStatus(rest)
    case "wait": hWait(Double(rest) ?? 1)
    case "click":
        let at = rest.split(separator: ",").compactMap { Double($0) }
        hWindow.orderFrontRegardless()
        hMouse(.leftMouseDown, at[0], at[1]); hWait(0.15); hMouse(.leftMouseUp, at[0], at[1]); hWait(0.3)
    case "move":
        let at = rest.split(separator: ",").compactMap { Double($0) }
        hMouse(.mouseMoved, at[0], at[1]); hWait(0.2)
    case "dump":
        print("status alive:", hStore.isAlive, "tab:", hStore.selectedTab.rawValue)
        for e in hStore.events { print("  event [\(hStore.section(of: e).rawValue)] \(e.kind) \(e.subject) | \(e.ts) | \(e.summary.prefix(70))") }
        for s in hStore.flow.judged where !s.passed { print("  judged \(s.mark) \(s.name) | entry \(s.entry) | \(s.events) events | \(s.ts)") }
        print("  judged in all:", hStore.flow.judged.count, "underway:", hStore.underway.count)
        if let r = hStore.report.report { print("  report:", r) }
    case "shot":
        hHost.layoutSubtreeIfNeeded()
        let rep = hHost.bitmapImageRepForCachingDisplay(in: hHost.bounds)!
        hHost.cacheDisplay(in: hHost.bounds, to: rep)
        try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: rest))
        print("shot", rest)
    default: print("not a step:", line)
    }
    hWait(0.05)
}
try? FileManager.default.removeItem(atPath: NSTemporaryDirectory() + "tangent-demo-status-\(getpid())")
exit(0)
