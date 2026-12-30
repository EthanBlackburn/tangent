// menubar.swift: native macOS menu bar app for Tangent (`Tangent.app`).
//
//   tangent-sensor menubar [--dir ~/.local/share/tangent/mac] [--tangent /path/to/tangent]
//
// Runs unprivileged in the user's Aqua GUI session (`LSUIElement = true`,
// zero Dock icon). Watches `status.json` and `feedback.ndjson` via kqueue,
// with a look every five seconds for a watcher that ended without saying so
// and for the alerts' ages, renders a crisp monochrome template icon with an optional
// status dot only when action is needed, and opens a native Alert Inspector
// panel for any recent alert or clicked notification.

import AppKit
import Foundation
import UserNotifications

// MARK: data model (matches crates/cli/src/status.rs)

struct AlertItem {
    let ts: String
    let verdict: String
    let subject: String
    let who: String
    let summary: String
    let finding: String
    let check: String
    let feedbackFile: String?
    let feedbackLine: [String: Any]?

    /// Stable key matching `feedback.ndjson` lines (`session.id` + `reviewed` ts).
    var feedbackKey: String {
        let sid = (feedbackLine?["session"] as? [String: Any])?["id"] as? String ?? ""
        return "\(sid)|\(ts)"
    }

    static func parse(_ dict: [String: Any]) -> AlertItem? {
        let s = { (k: String) in dict[k] as? String ?? "" }
        let verdict = s("verdict")
        guard !verdict.isEmpty else { return nil }
        return AlertItem(
            ts: s("ts"),
            verdict: verdict,
            subject: s("subject"),
            who: s("who"),
            summary: s("summary"),
            finding: s("finding"),
            check: s("check"),
            feedbackFile: dict["feedback_file"] as? String,
            feedbackLine: dict["feedback_line"] as? [String: Any]
        )
    }
}

/// A session the watcher has in hand and has not judged: still being
/// gathered, or with the judge.
struct UnderwaySession: Identifiable, Equatable {
    let id: String
    /// The session and the window of it: what `tangent session` is asked for.
    let sid: String
    let window: String
    /// The same while it is gathered and while it is with the judge.
    var key: String { "\(sid)|\(window)" }
    /// `grouping` or `judging`.
    let stage: String
    let entry: String
    /// What it is called: the watcher's name for it (what was asked of an
    /// agent, launchd's job, the shell and its terminal, the app), or the
    /// name of what was launched.
    let name: String
    let events: Int
    let since: String

    static func parse(_ of: [String: Any]) -> UnderwaySession? {
        guard let stage = of["stage"] as? String else { return nil }
        let sid = of["id"] as? String ?? ""
        let window = of["window"] as? String ?? ""
        return UnderwaySession(
            id: "\(stage)|\(sid)|\(window)",
            sid: sid,
            window: window,
            stage: stage,
            entry: of["entry"] as? String ?? "",
            name: (of["name"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? ((of["entry"] as? String ?? "") as NSString).lastPathComponent,
            events: of["events"] as? Int ?? 0,
            since: of["since"] as? String ?? ""
        )
    }
}

struct WatchStatus {
    let state: String
    let pid: Int32?
    let startedAt: String?
    let updatedAt: String
    let models: String
    let checked: Int
    let flagged: Int
    let pending: Int
    let alerts: Int
    let recentAlerts: [AlertItem]
    let error: String?
    let needsFda: Bool
    /// How long the models take in this run, in seconds, the median and
    /// the 95th percentile: the judge a request, and an alert from flagged
    /// to its review's verdict. Nil until there is one.
    let judgeSeconds: (p50: Double, p95: Double)?
    let reviewSeconds: (p50: Double, p95: Double)?
    /// This run's tokens and rate, as the watcher works them out:
    /// numbers by name, a node's output speed under `speed.<node>`.
    let usage: [String: Double]
    /// Sessions not yet judged: how many are being gathered and how many
    /// are with the judge, and the latest of them.
    let grouping: Int
    let judging: Int
    let underway: [UnderwaySession]
    /// How much comes in and whether the judge keeps up with it, as the
    /// watcher works it out (`flow` in status.rs): the records read and the
    /// sessions judged, each a minute, nil until there is a rate; how many
    /// sessions have closed and are not judged, and how long ago the oldest
    /// of them closed; and whether that is too long.
    let recordsPerMinute: Double?
    let judgedPerMinute: Double?
    let waiting: Int
    let behindSeconds: Int
    let behind: Bool
    /// The events the kernel dropped because the sensor's reader was too
    /// slow to take them, which are in no session: a minute over the last
    /// minute, nil until there is a rate, and in all this run.
    let droppedPerMinute: Double?
    let dropped: Int
    /// Why the judge's model does not answer, while it is down.
    let modelDown: String?

    /// What is wrong with a sensor that is connected: events are being
    /// dropped. Two words for the status pill, and why. Nil when none are.
    var sensorTrouble: (short: String, why: String)? {
        guard let droppedPerMinute, droppedPerMinute > 0 else { return nil }
        return (
            "Dropping events",
            "Dropping events: \(counted(droppedPerMinute)) in the last minute, \(counted(Double(dropped))) in this run"
        )
    }

    /// How many sessions wait for the judge and for how long, in words.
    var withTheJudge: String {
        "\(waiting) session\(waiting == 1 ? "" : "s") waiting for the judge, the oldest for \(spokenSeconds(Double(behindSeconds)))"
    }

    /// What is wrong with the models when it is not their credentials: the
    /// judge's is down, or answers slower than sessions come in. Two words
    /// for the status pill, and why. Nil when neither.
    var modelsTrouble: (short: String, why: String)? {
        if let modelDown, !modelDown.isEmpty {
            return ("Model down", "Not responding: \(modelDown)")
        }
        if behind {
            return ("Falling behind", "Not keeping up: \(withTheJudge)")
        }
        return nil
    }

    /// True if the watch process is actually alive right now.
    var isAlive: Bool {
        guard state == "watching" || state == "starting", let pid, pid > 0 else { return false }
        return Darwin.kill(pid, 0) == 0 || errno == EPERM
    }

    private static func spread(_ value: Any?) -> (p50: Double, p95: Double)? {
        guard let of = value as? [String: Any],
              let p50 = (of["p50"] as? NSNumber)?.doubleValue,
              let p95 = (of["p95"] as? NSNumber)?.doubleValue else { return nil }
        return (p50, p95)
    }

    static func load(from dir: String) -> WatchStatus? {
        let path = (dir as NSString).appendingPathComponent("status.json")
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
              let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { return nil }
        let s = { (k: String) in dict[k] as? String ?? "" }
        let n = { (k: String) in dict[k] as? Int ?? 0 }
        let recent = (dict["recent_alerts"] as? [[String: Any]] ?? []).compactMap(AlertItem.parse)
        let pidVal = (dict["pid"] as? Int).map { Int32($0) }
        let flow = dict["flow"] as? [String: Any] ?? [:]
        return WatchStatus(
            state: s("state"),
            pid: pidVal,
            startedAt: dict["started_at"] as? String,
            updatedAt: s("updated_at"),
            models: s("models"),
            checked: n("checked"),
            flagged: n("flagged"),
            pending: n("pending"),
            alerts: n("alerts"),
            recentAlerts: recent,
            error: dict["error"] as? String,
            needsFda: dict["needs_fda"] as? Bool ?? false,
            judgeSeconds: spread(dict["judge_seconds"]),
            reviewSeconds: spread(dict["review_seconds"]),
            usage: {
                var flat: [String: Double] = [:]
                for (key, value) in dict["usage"] as? [String: Any] ?? [:] {
                    if let n = value as? NSNumber, !(value is Bool) { flat[key] = n.doubleValue }
                    for (node, speed) in value as? [String: Any] ?? [:] {
                        if let n = speed as? NSNumber { flat["speed.\(node)"] = n.doubleValue }
                    }
                }
                return flat
            }(),
            grouping: (dict["underway"] as? [String: Any])?["grouping"] as? Int ?? 0,
            judging: (dict["underway"] as? [String: Any])?["judging"] as? Int ?? 0,
            underway: ((dict["underway"] as? [String: Any])?["sessions"] as? [[String: Any]] ?? [])
                .compactMap(UnderwaySession.parse),
            recordsPerMinute: (flow["records_per_minute"] as? NSNumber)?.doubleValue,
            judgedPerMinute: (flow["judged_per_minute"] as? NSNumber)?.doubleValue,
            waiting: flow["waiting"] as? Int ?? 0,
            behindSeconds: flow["behind_seconds"] as? Int ?? 0,
            behind: flow["behind"] as? Bool ?? false,
            droppedPerMinute: (flow["dropped_per_minute"] as? NSNumber)?.doubleValue,
            dropped: flow["dropped"] as? Int ?? 0,
            modelDown: dict["model_down"] as? String
        )
    }
}

/// The model that judges this Mac, from `tangent status --json`'s `model`.
struct LocalModel {
    /// Where it runs, and the model, each in a few words.
    let name: String
    let models: String
    /// Whether this Mac can run it.
    let ready: Bool
    /// When it cannot, why.
    let note: String?

    static func parse(_ dict: [String: Any]) -> LocalModel? {
        guard let name = dict["name"] as? String else { return nil }
        return LocalModel(
            name: name,
            models: dict["models"] as? String ?? "",
            ready: dict["ready"] as? Bool ?? false,
            note: dict["note"] as? String
        )
    }
}

/// Where the install of the model and its engine stands, from `tangent
/// model status --json`. One install runs on a Mac at a time, whoever
/// started it (this app, `tangent model fetch`, the watch), and this is the
/// one thing all of them say of it.
struct ModelInstall: Equatable {
    enum State: String { case absent, fetching, ready, failed }
    let state: State
    /// What is being fetched, while something is.
    let fetching: String?
    /// The bytes that are here, of how many.
    let have: Int64
    let total: Int64
    /// Why the last install stopped, where it failed.
    let error: String?

    var fraction: Double { total > 0 ? min(1, Double(have) / Double(total)) : 0 }

    /// The same, as under way: what is shown from the moment one is started.
    var begun: ModelInstall {
        ModelInstall(state: .fetching, fetching: nil, have: have, total: total, error: nil)
    }

    static func parse(_ dict: [String: Any]) -> ModelInstall? {
        guard let state = (dict["state"] as? String).flatMap(State.init(rawValue:)) else { return nil }
        return ModelInstall(
            state: state,
            fetching: dict["fetching"] as? String,
            have: (dict["have"] as? NSNumber)?.int64Value ?? 0,
            total: (dict["total"] as? NSNumber)?.int64Value ?? 0,
            error: dict["error"] as? String
        )
    }
}

/// Reads answered alert keys (`session.id|reviewed`) from `feedback.ndjson`.
private func loadAnsweredAlerts(in dir: String) -> [String: String] {
    let path = (dir as NSString).appendingPathComponent("feedback.ndjson")
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else { return [:] }
    var answered: [String: String] = [:]
    for line in text.split(separator: "\n") {
        guard let data = line.data(using: .utf8),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let answer = obj["answer"] as? String
        else { continue }
        let sid = (obj["session"] as? [String: Any])?["id"] as? String ?? ""
        let reviewed = obj["reviewed"] as? String ?? ""
        answered["\(sid)|\(reviewed)"] = answer
    }
    return answered
}

// MARK: vector template icon (drawn from icon.svg)

/// Crisp 18x18 monochrome template icon matching Tangent's stacked chevron mark.
/// Because `isTemplate = true`, macOS automatically adapts it to light, dark,
/// and translucent wallpaper menu bars.
private func makeTangentTemplateIcon() -> NSImage {
    let size = NSSize(width: 18, height: 18)
    let image = NSImage(size: size, flipped: true) { rect in
        NSColor.black.setFill()
        // Coordinates normalized from icon.svg (viewBox 1024x1024, centered mark).
        // Top solid chevron layer + bottom offset chevron layer, scaled cleanly
        // into the 18x18 menu bar optical box.
        let top = NSBezierPath()
        top.move(to: NSPoint(x: 2.4, y: 10.7))
        top.line(to: NSPoint(x: 8.9, y: 5.7))
        top.line(to: NSPoint(x: 6.1, y: 3.5))
        top.line(to: NSPoint(x: 7.6, y: 2.3))
        top.line(to: NSPoint(x: 16.0, y: 8.8))
        top.line(to: NSPoint(x: 14.5, y: 10.0))
        top.line(to: NSPoint(x: 11.4, y: 7.6))
        top.line(to: NSPoint(x: 4.8, y: 12.7))
        top.close()
        top.lineJoinStyle = .round
        top.fill()

        // Lower parallel ribbon giving the signature stacked Tangent silhouette.
        let bottom = NSBezierPath()
        bottom.move(to: NSPoint(x: 2.4, y: 13.7))
        bottom.line(to: NSPoint(x: 5.0, y: 15.7))
        bottom.line(to: NSPoint(x: 11.4, y: 10.8))
        bottom.line(to: NSPoint(x: 14.5, y: 13.2))
        bottom.line(to: NSPoint(x: 16.0, y: 12.0))
        bottom.line(to: NSPoint(x: 11.4, y: 8.5))
        bottom.line(to: NSPoint(x: 4.8, y: 13.6))
        bottom.line(to: NSPoint(x: 3.6, y: 12.7))
        bottom.close()
        bottom.lineJoinStyle = .round
        bottom.fill()
        return true
    }
    image.isTemplate = true
    return image
}

private func symbolImage(_ name: String, color: NSColor) -> NSImage? {
    let config = NSImage.SymbolConfiguration(pointSize: 12, weight: .semibold)
        .applying(NSImage.SymbolConfiguration(paletteColors: [color]))
    return NSImage(systemSymbolName: name, accessibilityDescription: nil)?
        .withSymbolConfiguration(config)
}

func relativeTime(_ rfc3339: String) -> String {
    let fmt = ISO8601DateFormatter()
    fmt.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let date = fmt.date(from: rfc3339) ?? ISO8601DateFormatter().date(from: rfc3339)
    guard let date else { return rfc3339 }
    let secs = max(0, Int(Date().timeIntervalSince(date)))
    if secs < 60 { return "just now" }
    if secs < 3600 { return "\(secs / 60)m ago" }
    if secs < 86400 { return "\(secs / 3600)h ago" }
    return "\(secs / 86400)d ago"
}

// MARK: menu bar controller

private let openWindowNotification = Notification.Name("com.ethanblackburn.tangent.openWindow")
/// Posted by the menu bar launchd runs when another already is: that one
/// ends, and launchd's takes its place.
private let giveWayNotification = Notification.Name("com.ethanblackburn.tangent.giveWay")
/// The job `tangent up` gives launchd for the menu bar, as launchd names it
/// to the process it starts.
private let menuBarJob = "com.ethanblackburn.tangent.sensor.menubar"
/// Left in the watch's directory by a menu bar that gave way with its
/// window open, for the one that takes its place to open its own.
private let windowWasOpen = "menubar.window-open"

private final class MenuBarController: NSObject, NSApplicationDelegate, NSMenuDelegate, UNUserNotificationCenterDelegate {
    let watchDir: String
    let tangentBin: String
    let store: TangentStore

    private var statusItem: NSStatusItem!
    private var dotLayer: CALayer?
    private var dirSource: DispatchSourceFileSystemObject?
    private var dirFd: Int32 = -1
    private var timer: Timer?
    private var currentStatus: WatchStatus?
    private var answered: [String: String] = [:]
    private var windowController: TangentWindowController?
    private var busyAction: String?
    /// Where macOS is asked of Tangent's jobs, and whether it is being asked.
    private let jobsQueue = DispatchQueue(label: "tangent.menubar.jobs", qos: .utility)
    private var readingJobs = false
    /// Whether the window has been opened by itself for Tangent never
    /// having been started, which it is once a start.
    private var openedUnasked = false
    /// The model's install: when it is next asked after, whether it is
    /// being asked after, whether the first run has been gone on with (it
    /// is started unasked from there), and the one this menu bar started.
    private var installTimer: Timer?
    private var installTicks = 0
    private var readingInstall = false
    private var installWanted = false
    private var installer: Process?

    init(watchDir: String, tangentBin: String) {
        self.watchDir = watchDir
        self.tangentBin = tangentBin
        self.store = TangentStore(watchDir: watchDir, tangentBin: tangentBin)
        super.init()
        wireStore()
    }

    private func wireStore() {
        store.onRunCLI = { [weak self] args, label in
            self?.runTangentCLI(args, busyLabel: label)
        }
        store.onOpenFDA = { [weak self] in
            self?.openFullDiskAccess()
        }
        store.onOpenLog = { [weak self] in
            self?.openWatchLog()
        }
        store.onOpenFolder = { [weak self] in
            self?.openDataFolder()
        }
        store.onCopyStatus = { [weak self] in
            self?.copyDiagnostics()
        }
        store.onUninstall = { [weak self] in
            self?.confirmUninstall()
        }
        store.onCheckForUpdates = {
            Updater.shared.checkNow()
        }
        store.onReloadRequested = { [weak self] in
            self?.reload()
            self?.refreshModel()
        }
        store.onInstallModel = { [weak self] again in
            self?.installWanted = true
            self?.installModel(again: again)
        }
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        installStandardMainMenu()

        // Set notification delegate so clicks on banners route directly here.
        if Bundle.main.bundleIdentifier != nil {
            let center = UNUserNotificationCenter.current()
            center.delegate = self
            registerAnswers(center)
        }

        // Bring the main window forward if the user opens Tangent.app again
        // from Finder / Spotlight while this menu bar instance is running.
        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(openedAgain),
            name: openWindowNotification,
            object: nil
        )
        // launchd's own menu bar takes over from one started by hand
        DistributedNotificationCenter.default().addObserver(
            self,
            selector: #selector(giveWay),
            name: giveWayNotification,
            object: nil
        )

        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            button.image = makeTangentTemplateIcon()
            button.imagePosition = .imageOnly
            button.wantsLayer = true
            button.toolTip = "Tangent"
        }

        let menu = NSMenu()
        menu.delegate = self
        statusItem.menu = menu

        startWatchingDirectory()
        // before the window is first shown: a Mac nobody has set Tangent up
        // on opens at the first run, not at a window with nothing in it
        store.onboarding = store.firstRunPageAtStart()
        reload()
        refreshModel()
        refreshInstall()

        // Lightweight liveness + relative-time refresh (5s).
        timer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.reload()
        }
        // The model's install, asked after each second while one is under
        // way or the first run is shown, every five while there is none,
        // and not at all once the model is here.
        installTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            guard let self else { return }
            guard self.store.install?.state != .ready else {
                self.installTimer?.invalidate()
                self.installTimer = nil
                return
            }
            self.installTicks += 1
            let shown = self.store.install?.state == .fetching || self.store.onboarding != nil
            if shown || self.installTicks % 5 == 0 { self.refreshInstall() }
        }

        // A release looks for the one after it, and says so here.
        Updater.shared.onFound = { [weak self] version in
            self?.store.updatesOn = Updater.shared.isOn
            self?.store.updateFound = version
        }
        Updater.shared.start()

        // Only launchd's: one opened by hand would end and not come back.
        if isLaunchdJob(menuBarJob) {
            endWhenReplaced(on: .main) { [weak self] in self?.endForTheNewApp(windowOpen: false) }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        DistributedNotificationCenter.default().removeObserver(self)
        timer?.invalidate()
        installTimer?.invalidate()
        dirSource?.cancel()
        if dirFd >= 0 { Darwin.close(dirFd) }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow()
        return true
    }

    @objc func openMainWindow() {
        let controller = ensureWindowController()
        controller.show()
    }

    /// The app was opened while this runs, by its icon or by a `tangent up`
    /// that chose no model: where none is chosen yet, that is to choose one.
    /// Ends this menu bar for launchd's, which waits for its lock. A window
    /// that is open is said to be, so that the person does not lose it.
    @objc private func giveWay() {
        if windowController?.window?.isVisible == true {
            let mark = (store.watchDir as NSString).appendingPathComponent(windowWasOpen)
            FileManager.default.createFile(atPath: mark, contents: nil)
        }
        NSApp.terminate(nil)
    }

    @objc private func openedAgain() {
        // Opened by an update that has just put a new app where this one
        // runs from: the window is the new menu bar's to open, not this
        // one's to open and take away again a few seconds on.
        if isLaunchdJob(menuBarJob), programWasReplaced() {
            endForTheNewApp(windowOpen: true)
            return
        }
        openMainWindow()
    }

    /// The app was replaced under this menu bar (replaced.swift): it ends,
    /// and launchd starts the new one, which opens its window where this
    /// one's was open.
    private func endForTheNewApp(windowOpen: Bool) {
        if windowOpen || windowController?.window?.isVisible == true {
            let mark = (store.watchDir as NSString).appendingPathComponent(windowWasOpen)
            FileManager.default.createFile(atPath: mark, contents: nil)
        }
        NSApp.terminate(nil)
    }

    private func ensureWindowController() -> TangentWindowController {
        if let existing = windowController {
            return existing
        }
        let created = TangentWindowController(store: store)
        windowController = created
        return created
    }

    // MARK: notification click handling inside the menu bar app

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let content = response.notification.request.content
        let action = response.actionIdentifier
        if action == UNNotificationDefaultActionIdentifier {
            DispatchQueue.main.async { [weak self] in
                self?.openNotificationDetail(content)
            }
        } else if answers.contains(where: { $0.written == action }) {
            keep(action, for: content.userInfo)
            DispatchQueue.main.async { [weak self] in self?.reload() }
        }
        completionHandler()
    }

    private func openNotificationDetail(_ content: UNNotificationContent) {
        reload()
        let matched = currentStatus?.recentAlerts.first(where: {
            $0.who == content.subtitle || $0.subject == content.subtitle
        })
        store.selectAlert(
            matchingSubjectOrTs: matched?.ts ?? "",
            subject: matched?.subject ?? content.subtitle
        )
        openMainWindow()
    }

    // MARK: kqueue directory watcher

    private func startWatchingDirectory() {
        try? FileManager.default.createDirectory(atPath: watchDir, withIntermediateDirectories: true)
        dirFd = Darwin.open(watchDir, O_EVTONLY)
        guard dirFd >= 0 else { return }
        let src = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: dirFd,
            eventMask: [.write, .rename, .extend, .attrib],
            queue: .main
        )
        src.setEventHandler { [weak self] in
            self?.reload()
        }
        dirSource = src
        src.resume()
    }

    // MARK: state & icon refresh

    private func reload() {
        currentStatus = WatchStatus.load(from: watchDir)
        answered = loadAnsweredAlerts(in: watchDir)
        store.status = currentStatus
        store.answered = answered
        readJobs()
        if windowController?.window?.isVisible == true {
            store.reloadHistory()
        }
        updateIcon()
    }

    /// Asks macOS where Tangent's jobs stand, off the main thread. Each
    /// answer is a round trip to another process, this is asked whenever
    /// the watch's folder changes, and a watch that is starting, or failing
    /// for want of Full Disk Access, changes it several times a second:
    /// asked on the main thread, that is the window not answering.
    private func readJobs() {
        guard !readingJobs else { return }
        readingJobs = true
        jobsQueue.async { [weak self] in
            let waits = jobsWaitForApproval()
            let on = sensorIsOn()
            DispatchQueue.main.async {
                guard let self else { return }
                self.readingJobs = false
                if self.store.needsApproval != waits { self.store.needsApproval = waits }
                if self.store.sensorOn != on { self.store.sensorOn = on }
            }
        }
    }

    private var unacknowledgedAlerts: [AlertItem] {
        (currentStatus?.recentAlerts ?? []).filter { answered[$0.feedbackKey] == nil }
    }

    private var daemonConnected: Bool {
        let sockDir = ProcessInfo.processInfo.environment["TANGENT_SENSOR_SOCKET_DIR"] ?? "/var/run/tangent"
        let esPath = (sockDir as NSString).appendingPathComponent("es.sock")
        return FileManager.default.fileExists(atPath: esPath)
    }

    private func updateIcon() {
        guard let button = statusItem.button else { return }
        let status = currentStatus
        let alive = status?.isAlive ?? false
        let needsFda = status?.needsFda ?? false
        let hasError = (status?.state == "error") && !alive
        let unread = unacknowledgedAlerts
        // a judge that is down or behind, or a sensor that drops events,
        // while the watch runs
        let trouble = alive ? (status?.modelsTrouble ?? status?.sensorTrouble) : nil

        button.appearsDisabled = !alive && unread.isEmpty && !needsFda && !hasError
            && !store.neverStarted

        let dotColor: NSColor?
        if !unread.isEmpty {
            dotColor = .systemRed
            button.toolTip = "Tangent — \(unread.count) alert\(unread.count == 1 ? "" : "s") to review"
        } else if needsFda || hasError {
            dotColor = .systemOrange
            if needsFda {
                button.toolTip = "Tangent — Grant Full Disk Access"
            } else {
                button.toolTip = "Tangent — Attention needed"
            }
        } else if let trouble {
            dotColor = .systemOrange
            button.toolTip = "Tangent — \(trouble.why)"
        } else if alive {
            dotColor = nil
            let count = status?.checked ?? 0
            button.toolTip = "Tangent — Watching this Mac (\(count) checked)"
        } else if store.neverStarted {
            dotColor = .systemOrange
            button.toolTip = "Tangent — Not started"
        } else {
            dotColor = nil
            button.toolTip = "Tangent — Paused"
        }

        dotLayer?.removeFromSuperlayer()
        dotLayer = nil
        if let color = dotColor, let hostLayer = button.layer {
            let dot = CALayer()
            let diameter: CGFloat = 6.0
            dot.frame = CGRect(
                x: button.bounds.width - diameter - 2.5,
                y: 3.0,
                width: diameter,
                height: diameter
            )
            dot.cornerRadius = diameter / 2.0
            dot.backgroundColor = color.cgColor
            hostLayer.addSublayer(dot)
            dotLayer = dot
        }
    }

    // MARK: NSMenuDelegate (rebuild cleanly on open)

    func menuNeedsUpdate(_ menu: NSMenu) {
        reload()
        menu.removeAllItems()

        let status = currentStatus
        let alive = status?.isAlive ?? false
        let needsFda = status?.needsFda ?? false
        let hasError = (status?.state == "error") && !alive
        let unread = unacknowledgedAlerts

        // 0. Open companion window
        let openApp = NSMenuItem(title: "Open Tangent…", action: #selector(openMainWindow), keyEquivalent: "o")
        openApp.target = self
        menu.addItem(openApp)
        menu.addItem(.separator())

        // 1. Status header
        let headerTitle: String
        let headerSymbol: String
        let headerColor: NSColor
        if let busyAction {
            headerTitle = busyAction
            headerSymbol = "ellipsis.circle.fill"
            headerColor = .secondaryLabelColor
        } else if needsFda {
            headerTitle = "Needs Full Disk Access"
            headerSymbol = "exclamationmark.triangle.fill"
            headerColor = .systemOrange
        } else if hasError {
            headerTitle = "Watcher Stopped (Error)"
            headerSymbol = "exclamationmark.circle.fill"
            headerColor = .systemOrange
        } else if alive && status?.state == "starting" {
            headerTitle = "Starting…"
            headerSymbol = "circle.fill"
            headerColor = .systemYellow
        } else if alive {
            headerTitle = "Watching this Mac"
            headerSymbol = "circle.fill"
            headerColor = .systemGreen
        } else if store.neverStarted {
            headerTitle = "Not started"
            headerSymbol = "exclamationmark.circle.fill"
            headerColor = .systemOrange
        } else {
            headerTitle = "Paused"
            headerSymbol = "pause.circle.fill"
            headerColor = .secondaryLabelColor
        }

        let header = NSMenuItem(title: headerTitle, action: nil, keyEquivalent: "")
        header.image = symbolImage(headerSymbol, color: headerColor)
        header.isEnabled = false
        menu.addItem(header)

        // 2. Model + activity subtitles
        if let models = status?.models, !models.isEmpty {
            let modelItem = NSMenuItem(title: "  \(models)", action: nil, keyEquivalent: "")
            modelItem.isEnabled = false
            menu.addItem(modelItem)
        }

        if alive, let status {
            let noun = status.checked == 1 ? "session" : "sessions"
            var stats = "  \(status.checked) \(noun) checked"
            if status.pending > 0 {
                stats += " · \(status.pending) reviewing…"
            } else if unread.isEmpty {
                stats += " · all clear"
            } else {
                stats += " · \(unread.count) alert\(unread.count == 1 ? "" : "s")"
            }
            let statsItem = NSMenuItem(title: stats, action: nil, keyEquivalent: "")
            statsItem.isEnabled = false
            menu.addItem(statsItem)
        } else if let err = status?.error, !err.isEmpty, !needsFda {
            let shortErr = err.count > 68 ? String(err.prefix(65)) + "…" : err
            let errItem = NSMenuItem(title: "  \(shortErr)", action: nil, keyEquivalent: "")
            errItem.isEnabled = false
            menu.addItem(errItem)
        }

        // 3. One-click fixes when action is needed
        if needsFda {
            menu.addItem(.separator())
            let fda = NSMenuItem(title: "Grant Full Disk Access…", action: #selector(openFullDiskAccess), keyEquivalent: "")
            fda.target = self
            fda.image = symbolImage("lock.shield", color: .systemOrange)
            menu.addItem(fda)
        }

        // 4. Recent Alerts section
        menu.addItem(.separator())
        let alerts = status?.recentAlerts ?? []
        if alerts.isEmpty {
            let none = NSMenuItem(title: "No recent alerts", action: nil, keyEquivalent: "")
            none.isEnabled = false
            menu.addItem(none)
        } else {
            let heading = NSMenuItem(title: "Recent Alerts", action: nil, keyEquivalent: "")
            heading.isEnabled = false
            menu.addItem(heading)
            for (index, alert) in alerts.enumerated() {
                let isAnswered = answered[alert.feedbackKey] != nil
                let label = alert.subject.isEmpty ? alert.who : alert.subject
                let title = "\(label) · \(relativeTime(alert.ts))"
                let item = NSMenuItem(title: title, action: #selector(openAlert(_:)), keyEquivalent: "")
                item.target = self
                item.tag = index
                if isAnswered {
                    item.image = symbolImage("checkmark.circle", color: .secondaryLabelColor)
                } else {
                    let color: NSColor = alert.verdict == "malicious" ? .systemRed : .systemOrange
                    item.image = symbolImage("exclamationmark.circle.fill", color: color)
                }
                item.toolTip = alert.summary
                menu.addItem(item)
            }
        }

        // 5. Primary controls
        menu.addItem(.separator())
        if alive {
            let pause = NSMenuItem(title: "Pause Watching", action: #selector(pauseWatching), keyEquivalent: "")
            pause.target = self
            pause.isEnabled = (busyAction == nil)
            menu.addItem(pause)
        } else {
            let resume = NSMenuItem(
                title: store.neverStarted ? "Start Watching" : "Resume Watching",
                action: #selector(resumeWatching), keyEquivalent: "")
            resume.target = self
            resume.isEnabled = (busyAction == nil)
            menu.addItem(resume)
        }

        // Attack simulation submenu
        let simItem = NSMenuItem(title: "Run Attack Simulation", action: nil, keyEquivalent: "")
        let simMenu = NSMenu()
        let simAgent = NSMenuItem(title: "AI coding agent takeover", action: #selector(simulateAgent), keyEquivalent: "")
        simAgent.target = self
        simMenu.addItem(simAgent)
        let simCreds = NSMenuItem(title: "Credentials sweep", action: #selector(simulateCredentials), keyEquivalent: "")
        simCreds.target = self
        simMenu.addItem(simCreds)
        simItem.submenu = simMenu
        menu.addItem(simItem)

        // 6. Utilities
        menu.addItem(.separator())
        let openLog = NSMenuItem(title: "Open Watch Log", action: #selector(openWatchLog), keyEquivalent: "")
        openLog.target = self
        menu.addItem(openLog)

        let openDir = NSMenuItem(title: "Open Data Folder", action: #selector(openDataFolder), keyEquivalent: "")
        openDir.target = self
        menu.addItem(openDir)

        let copyDiag = NSMenuItem(title: "Copy Status", action: #selector(copyDiagnostics), keyEquivalent: "")
        copyDiag.target = self
        menu.addItem(copyDiag)

        if Updater.shared.isOn {
            let title = Updater.shared.found.map { "Update to Tangent \($0)…" } ?? "Check for Updates…"
            let update = NSMenuItem(title: title, action: #selector(checkForUpdates), keyEquivalent: "")
            update.target = self
            menu.addItem(update)
        }

        // 7. Quit
        menu.addItem(.separator())
        let quit = NSMenuItem(title: "Quit Tangent", action: #selector(quitTangent), keyEquivalent: "q")
        quit.toolTip = "Stops watching and removes this icon. `tangent up` starts both again."
        quit.target = self
        menu.addItem(quit)
    }

    // MARK: actions

    @objc private func openAlert(_ sender: NSMenuItem) {
        guard let alerts = currentStatus?.recentAlerts, sender.tag >= 0, sender.tag < alerts.count else { return }
        let alert = alerts[sender.tag]
        store.selectAlert(matchingSubjectOrTs: alert.ts, subject: alert.subject)
        openMainWindow()
    }

    @objc private func openFullDiskAccess() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
            NSWorkspace.shared.open(url)
        }
    }

    @objc private func pauseWatching() {
        runTangentCLI(["down"], busyLabel: "Pausing…")
    }

    @objc private func resumeWatching() {
        runTangentCLI(["up"], busyLabel: "Starting…")
    }

    /// Asks, and then has `tangent uninstall` take Tangent's jobs back from
    /// macOS, this menu bar's last: dragging the app to the Trash alone
    /// would leave them registered.
    private func confirmUninstall() {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Uninstall Tangent?"
        alert.informativeText = "Tangent stops watching this Mac and no longer starts at login. Your logs are kept. Afterwards, move Tangent to the Trash."
        alert.addButton(withTitle: "Uninstall")
        alert.addButton(withTitle: "Cancel")
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        runTangentCLI(["uninstall"], busyLabel: "Uninstalling…")
    }

    private func runTangentCLI(_ args: [String], busyLabel: String) {
        busyAction = busyLabel
        store.busyAction = busyLabel
        store.lastErrorMessage = nil
        updateIcon()
        let bin = tangentBin
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = args
            let said = Pipe()
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = FileHandle.nullDevice
            proc.standardError = said
            // A Process that was never started must not be waited for: that
            // is an exception, and the end of the menu bar.
            var failure: String?
            do {
                try proc.run()
                // read to its end before the wait, so a long error fills no pipe
                let err = String(decoding: said.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                proc.waitUntilExit()
                if proc.terminationStatus != 0 {
                    let why = err.trimmingCharacters(in: .whitespacesAndNewlines)
                    failure = why.isEmpty
                        ? "`tangent \(args.joined(separator: " "))` did not finish (exit \(proc.terminationStatus))."
                        : String(why.suffix(700))
                }
            } catch {
                failure = "\(bin) could not be started: \(error.localizedDescription)"
            }
            DispatchQueue.main.async {
                self?.busyAction = nil
                self?.store.busyAction = nil
                self?.reload()
                self?.refreshModel()
                // The first run says it on its page, under the button that
                // was pressed, which is still there to press again. Anywhere
                // else it is said in a dialog of its own.
                if let failure {
                    if self?.store.onboarding != nil {
                        self?.store.lastErrorMessage = failure
                    } else {
                        self?.sayFailed(failure, args: args)
                    }
                }
            }
        }
    }

    /// Asks tangent whether this Mac can run its model, off the main thread.
    /// It is asked at the start and after each command run from here, not
    /// each time the menu opens.
    private func refreshModel() {
        let bin = tangentBin
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["status", "--json"]
            let out = Pipe()
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = FileHandle.nullDevice
            guard (try? proc.run()) != nil else { return }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            guard let dict = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
                  let model = (dict["model"] as? [String: Any]).flatMap(LocalModel.parse)
            else { return }
            DispatchQueue.main.async {
                guard let self else { return }
                self.store.model = model
                if self.installWanted { self.installModel(again: false) }
                // Installed and never started: the window is where it is
                // started, and it opens once, by itself. At the first run,
                // where this Mac has not had it.
                if let page = self.store.firstRunPageToResume() {
                    self.openedUnasked = true
                    self.store.onboarding = page
                    self.openMainWindow()
                } else if self.store.neverStarted && !self.openedUnasked && self.store.onboarding == nil {
                    self.openedUnasked = true
                    self.openMainWindow()
                }
                self.updateIcon()
            }
        }
    }

    /// Asks tangent where the model's install stands, off the main thread,
    /// and starts one where the first run has been gone on with and there
    /// is none.
    private func refreshInstall() {
        guard !readingInstall else { return }
        readingInstall = true
        let bin = tangentBin
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: bin)
            proc.arguments = ["model", "status", "--json"]
            let out = Pipe()
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = FileHandle.nullDevice
            var read: ModelInstall?
            if (try? proc.run()) != nil {
                let data = out.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                read = ((try? JSONSerialization.jsonObject(with: data)) as? [String: Any]).flatMap(ModelInstall.parse)
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.readingInstall = false
                if var read {
                    // one this menu bar has just started has not taken its
                    // lock yet: it is under way all the same
                    if read.state == .absent, self.installer?.isRunning == true { read = read.begun }
                    if self.store.install != read { self.store.install = read }
                }
                if self.installWanted { self.installModel(again: false) }
            }
        }
    }

    /// Starts the model's install, where this Mac can run the model, none
    /// of it is under way and nothing is here: `tangent model fetch`, left
    /// to run by itself. It is asked for as the first run is gone on with,
    /// and is not started twice: the install is one, under tangent's lock,
    /// and a second `fetch` would only wait for the first. One that failed
    /// is started again only when asked to (`again`), by its button.
    private func installModel(again: Bool) {
        guard store.model?.ready == true, installer?.isRunning != true, let stands = store.install else { return }
        guard stands.state == .absent || (again && stands.state == .failed) else { return }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: tangentBin)
        proc.arguments = ["model", "fetch"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        guard (try? proc.run()) != nil else { return }
        installer = proc
        store.install = stands.begun
    }

    /// `tangent up` asks for a password the first time, and from here there
    /// is nobody to ask: the way on is the same command in a terminal.
    private func sayFailed(_ what: String, args: [String]) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "Tangent could not do that"
        alert.informativeText = "\(what)\n\nRun `tangent \(args.joined(separator: " "))` in a terminal to see why."
        alert.runModal()
    }

    @objc private func simulateAgent() {
        launchSimulation("agent")
    }

    @objc private func simulateCredentials() {
        launchSimulation("credentials")
    }

    /// A drill is shown and agreed to in Tangent's window, and run from it.
    private func launchSimulation(_ name: String) {
        openMainWindow()
        store.drill.begin(name)
    }

    @objc private func checkForUpdates() {
        Updater.shared.checkNow()
    }

    @objc private func openWatchLog() {
        let logPath = (watchDir as NSString).appendingPathComponent("watch.log")
        if FileManager.default.fileExists(atPath: logPath) {
            NSWorkspace.shared.open(URL(fileURLWithPath: logPath))
        } else {
            openDataFolder()
        }
    }

    @objc private func openDataFolder() {
        NSWorkspace.shared.open(URL(fileURLWithPath: watchDir))
    }

    @objc private func copyDiagnostics() {
        let s = currentStatus
        let lines = [
            "Tangent status: \(s?.isAlive == true ? (s?.state ?? "watching") : (s?.state ?? "stopped"))",
            "Models: \(s?.models ?? "unknown")",
            "Checked: \(s?.checked ?? 0), Flagged: \(s?.flagged ?? 0), Pending: \(s?.pending ?? 0)",
            "Sensor daemon socket: \(daemonConnected ? "present" : "absent")",
            "Needs FDA: \(s?.needsFda == true ? "yes" : "no")",
            "Data dir: \(watchDir)",
        ]
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
    }

    /// Quit is the whole of Tangent: the watch and this icon, as `tangent
    /// down --all` stops them. launchd keeps the menu bar running, so one
    /// that only ended itself would be back in a few seconds, and "Pause
    /// Watching" is there for stopping the watch alone. Stopping the menu
    /// bar's agent ends this process, and the command with it, which by then
    /// has done what it was run for.
    @objc private func quitTangent() {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: tangentBin)
        proc.arguments = ["down", "--all"]
        proc.standardInput = FileHandle.nullDevice
        proc.standardOutput = FileHandle.nullDevice
        proc.standardError = FileHandle.nullDevice
        // without a tangent to run, at least this icon goes
        if (try? proc.run()) == nil {
            NSApp.terminate(nil)
        }
    }
}

// MARK: args & single-instance entrypoint

private func defaultWatchDir() -> String {
    let env = ProcessInfo.processInfo.environment
    if let xdg = env["XDG_DATA_HOME"], xdg.hasPrefix("/") {
        return (xdg as NSString).appendingPathComponent("tangent/mac")
    }
    return (NSHomeDirectory() as NSString).appendingPathComponent(".local/share/tangent/mac")
}

private func findTangentBinary() -> String {
    // the app's own, which is this version's, before one that was installed apart
    let candidates = [
        (Bundle.main.bundlePath as NSString).appendingPathComponent("Contents/MacOS/tangent"),
        "/opt/homebrew/bin/tangent",
        "/usr/local/bin/tangent",
        (NSHomeDirectory() as NSString).appendingPathComponent(".cargo/bin/tangent"),
        (NSHomeDirectory() as NSString).appendingPathComponent(".local/bin/tangent"),
    ]
    for path in candidates where FileManager.default.isExecutableFile(atPath: path) {
        return path
    }
    return "/usr/local/bin/tangent"
}

private var menuBarLockFd: Int32 = -1

/// Holds an exclusive lock on `<dir>/menubar.lock` so double-clicking
/// `Tangent.app` or restarting the LaunchAgent never spawns duplicate icons.
private func acquireMenuBarLock(in dir: String) -> Bool {
    try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
    let lockPath = (dir as NSString).appendingPathComponent("menubar.lock")
    let fd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
    guard fd >= 0 else { return true }
    if flock(fd, LOCK_EX | LOCK_NB) != 0 {
        Darwin.close(fd)
        return false
    }
    menuBarLockFd = fd
    return true
}

/// Takes the lock from the menu bar that holds it, for the one launchd
/// runs: asks that one to give way, and waits until it has. One too old to
/// be asked is waited for all the same, until it is quit.
///
/// launchd keeps its job alive, so a menu bar of its own that ended because
/// another was running was started again five seconds on, for as long as
/// the other ran: a process every five seconds, each a session to judge.
private func takeMenuBarLock(in dir: String) {
    let lockPath = (dir as NSString).appendingPathComponent("menubar.lock")
    let fd = Darwin.open(lockPath, O_CREAT | O_RDWR, 0o600)
    guard fd >= 0 else { return }
    DistributedNotificationCenter.default().postNotificationName(
        giveWayNotification,
        object: nil,
        userInfo: nil,
        deliverImmediately: true
    )
    while flock(fd, LOCK_EX) != 0 && errno == EINTR {}
    menuBarLockFd = fd
}

private var retainedMenuController: MenuBarController?

/// Attaches the menu bar controller to an already-running `NSApplication`
/// (used when the user opens `Tangent.app` directly from Finder/Spotlight).
/// When a menu bar instance is already running, asks it to bring the Tangent
/// window forward and returns false so this process can exit cleanly.
func startMenuBarInRunningApp() -> Bool {
    let watchDir = defaultWatchDir()
    guard acquireMenuBarLock(in: watchDir) else {
        DistributedNotificationCenter.default().postNotificationName(
            openWindowNotification,
            object: nil,
            userInfo: nil,
            deliverImmediately: true
        )
        return false
    }
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let controller = MenuBarController(watchDir: watchDir, tangentBin: findTangentBinary())
    retainedMenuController = controller
    app.delegate = controller
    controller.applicationDidFinishLaunching(Notification(name: NSApplication.didFinishLaunchingNotification))
    controller.openMainWindow()
    return true
}

/// Entrypoint for `tangent-sensor menubar [--open]`.
func runMenuBar() -> Never {
    var watchDir = defaultWatchDir()
    var tangentBin = findTangentBinary()
    var openWindow = false
    let args = Array(CommandLine.arguments.dropFirst(2))
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--dir":
            if i + 1 < args.count { watchDir = args[i + 1]; i += 2 } else { i += 1 }
        case "--tangent":
            if i + 1 < args.count { tangentBin = args[i + 1]; i += 2 } else { i += 1 }
        case "--open":
            openWindow = true
            i += 1
        default:
            i += 1
        }
    }

    if !acquireMenuBarLock(in: watchDir) {
        // Another menu bar instance is already running. launchd's takes its
        // place; any other leaves it be.
        guard ProcessInfo.processInfo.environment["XPC_SERVICE_NAME"] == menuBarJob else {
            if openWindow {
                DistributedNotificationCenter.default().postNotificationName(
                    openWindowNotification,
                    object: nil,
                    userInfo: nil,
                    deliverImmediately: true
                )
            }
            exit(0)
        }
        takeMenuBarLock(in: watchDir)
    }
    // the one before it gave way with its window open
    let mark = (watchDir as NSString).appendingPathComponent(windowWasOpen)
    if FileManager.default.fileExists(atPath: mark) {
        try? FileManager.default.removeItem(atPath: mark)
        openWindow = true
    }

    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)
    let controller = MenuBarController(watchDir: watchDir, tangentBin: tangentBin)
    retainedMenuController = controller
    app.delegate = controller
    if openWindow {
        DispatchQueue.main.async { controller.openMainWindow() }
    }
    app.run()
    exit(0)
}
