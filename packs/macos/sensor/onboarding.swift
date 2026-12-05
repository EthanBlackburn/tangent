// onboarding.swift: Tangent's first run, a page at a time, in the window that
// is Tangent's own afterwards.
//
// A Mac Tangent has just been put on has nobody chosen to judge it, no job
// macOS lets run, and no Full Disk Access. The window used to say which of
// those was next in a line of its sidebar. Here each is a page: what it is,
// why Tangent asks, and a button that does it or opens System Settings where
// it is done.
//
// Nothing is done here that was not done before. A model is still started by
// `tangent up` (menubar.swift's runTangentCLI), which has the app register its
// jobs (service.swift) and waits at Login Items for its switch; the pages read
// back what the window's store already knew, and say it where it is looked for.
//
//   TANGENT_ONBOARDING=welcome|how|model|permissions|done   opens at that page, whatever this Mac has: to look at one

import AppKit
import SwiftUI
import UserNotifications

/// The pages of the first run, in the order they are shown.
enum OnboardingPage: String {
    case welcome, how, model, permissions, done
}

/// Where it is kept that the first run is over, done or put off: it is shown once.
private let onboardedKey = "onboarded"

/// Where it is kept which page a first run is at, while one is under way.
private let onboardingAtKey = "onboardingAt"

/// Keeps the page a first run is at, or that none is under way. The app
/// that shows a first run is not always the one that finishes it: as soon
/// as Tangent's switch under Login Items is on, launchd starts a menu bar
/// of its own and the one opened by hand gives way to it (menubar.swift's
/// `giveWay`), in the middle of the page that asked for the switch.
func rememberOnboarding(at page: OnboardingPage?) {
    if let page {
        UserDefaults.standard.set(page.rawValue, forKey: onboardingAtKey)
    } else {
        UserDefaults.standard.removeObject(forKey: onboardingAtKey)
    }
}

extension TangentStore {
    /// The page this Mac's first run opens at, as Tangent starts. The first
    /// page, where nobody has been chosen to judge and the first run has
    /// not been seen; the page it was at, where one was under way when
    /// Tangent last ended. Read before `tangent status` has answered, so
    /// that the window does not open as its own and then turn into this.
    func firstRunPageAtStart() -> OnboardingPage? {
        if let named = ProcessInfo.processInfo.environment["TANGENT_ONBOARDING"],
           let page = OnboardingPage(rawValue: named) {
            return page
        }
        guard !UserDefaults.standard.bool(forKey: onboardedKey) else { return nil }
        // nobody chosen is the start of it, whatever page was kept: a page
        // kept from a Tangent that was taken off this Mac since
        guard ServiceConfigStore.hasChoice(in: watchDir) else { return .welcome }
        return UserDefaults.standard.string(forKey: onboardingAtKey).flatMap(OnboardingPage.init(rawValue:))
    }

    /// The first run's first page, for a Mac that turns out to have nobody
    /// chosen once `tangent status` has answered, and has not seen it.
    func firstRunPageToResume() -> OnboardingPage? {
        guard onboarding == nil, !UserDefaults.standard.bool(forKey: onboardedKey) else { return nil }
        return needsModel ? .welcome : nil
    }

    /// The first run is over: done, or put off. The window is its own again.
    func endOnboarding() {
        UserDefaults.standard.set(true, forKey: onboardedKey)
        onboarding = nil
    }

    /// Whether Tangent watches: its jobs run, and its sensor reads. A
    /// watch that is starting has not tried to read yet: for its first few
    /// seconds it says nothing of Full Disk Access, with it or without.
    var watches: Bool { isAlive && status?.state == "watching" && !needsFda }
}

/// Whether this app may read what Full Disk Access guards, asked the one way
/// there is: by trying to open something it guards. The try is also what
/// puts Tangent in System Settings' list, with its switch off, on a Mac
/// where it has not been asked for before.
private func mayReadTheDisk() -> Bool {
    let guarded = (NSHomeDirectory() as NSString)
        .appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db")
    let fd = open(guarded, O_RDONLY)
    guard fd >= 0 else { return false }
    close(fd)
    return true
}

/// What macOS says of Tangent's notifications and of its Full Disk Access,
/// read again every two seconds while the page that asks is shown: each is
/// granted in System Settings or on macOS's own banner, and neither tells
/// the app.
private final class NotificationsAsked: ObservableObject {
    @Published var status: UNAuthorizationStatus = .notDetermined
    /// The app itself may read the disk. The sensor is what needs to, and
    /// says so once it runs (the store's `needsFda`); this is what is known
    /// before it does.
    @Published var disk = false
    /// Grant… was pressed for the disk: System Settings is open at its list.
    @Published var diskAsked = false
    private var timer: Timer?

    var allowed: Bool { status == .authorized || status == .provisional }

    /// Opens System Settings at the list, having tried the disk first so
    /// that Tangent is in it.
    func askForDisk(open settings: () -> Void) {
        tryTheDisk()
        diskAsked = true
        settings()
    }

    /// Where the disk is tried from: never the thread the window is drawn on.
    private let trying = DispatchQueue(label: "tangent.onboarding.disk", qos: .utility)

    private func tryTheDisk() {
        trying.async { [weak self] in
            let may = mayReadTheDisk()
            DispatchQueue.main.async {
                guard let self, self.disk != may else { return }
                self.disk = may
            }
        }
    }

    func watch() {
        // once as the page opens, which is also what puts Tangent in the list
        tryTheDisk()
        read()
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in self?.read() }
    }

    func stop() {
        timer?.invalidate()
        timer = nil
    }

    private func read() {
        // tried again only once it has been asked for: each try that is
        // refused is one more line in macOS's log
        if diskAsked { tryTheDisk() }
        // macOS asks nothing of a binary that is not in a bundle
        guard Bundle.main.bundleIdentifier != nil else { return }
        UNUserNotificationCenter.current().getNotificationSettings { [weak self] settings in
            DispatchQueue.main.async { self?.status = settings.authorizationStatus }
        }
    }

    /// Asks, the first time. macOS asks an app once: after a no, its switch
    /// in System Settings is the only way, and that is opened.
    func ask() {
        guard Bundle.main.bundleIdentifier != nil else { return }
        if status == .denied {
            DispatchQueue.global(qos: .userInitiated).async { openSettings() }
            return
        }
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { [weak self] _, _ in
            DispatchQueue.main.async { self?.read() }
        }
    }
}

// MARK: the pages

struct OnboardingView: View {
    @ObservedObject var store: TangentStore
    let page: OnboardingPage

    /// The choice picked on the model's page, and what was typed for it.
    @State private var picked: String?
    @State private var drafts: [String: String] = [:]
    @StateObject private var asked = NotificationsAsked()

    var body: some View {
        ZStack {
            Theme.canvas.ignoresSafeArea()
            VStack(spacing: 0) {
                // in the middle of what the window has while it fits, and
                // scrolled where it does not: a page with a key to type is
                // taller than the rest
                GeometryReader { room in
                    ScrollView {
                        Group {
                            switch page {
                            case .welcome: welcome
                            case .model: model
                            case .permissions: permissions
                            case .how: how
                            case .done: done
                            }
                        }
                        .frame(maxWidth: 560)
                        .padding(.horizontal, 40)
                        .padding(.top, 38)
                        .padding(.bottom, 18)
                        .frame(maxWidth: .infinity, minHeight: room.size.height)
                    }
                }
                // what is scrolled under the buttons fades out, not cut off
                .overlay(alignment: .bottom) {
                    LinearGradient(
                        colors: [Theme.canvas.opacity(0), Theme.canvas],
                        startPoint: .top,
                        endPoint: .bottom
                    )
                    .frame(height: 18)
                    .allowsHitTesting(false)
                }
                // the way on and the way back, under it and never scrolled away
                Group {
                    switch page {
                    case .model: modelWays
                    case .permissions: permissionsWays
                    case .how: howWays
                    case .welcome, .done: EmptyView()
                    }
                }
                .padding(.top, 6)
                .padding(.bottom, 24)
            }
            .id(page)
            .transition(.opacity)
        }
        .animation(.easeInOut(duration: 0.16), value: page)
    }

    private func go(_ to: OnboardingPage) {
        store.lastErrorMessage = nil
        store.onboarding = to
    }

    // MARK: welcome

    private var welcome: some View {
        VStack(spacing: 0) {
            Image(nsImage: NSApp.applicationIconImage)
                .resizable()
                .interpolation(.high)
                .frame(width: 116, height: 116)
                // lifted off the page a little, as it is off the Dock
                .shadow(color: Color.black.opacity(0.22), radius: 14, x: 0, y: 6)
            Heading(
                title: "Get started with Tangent",
                detail: "Three steps: see what it does, choose a model, and let it watch this Mac."
            )
            .padding(.top, 18)
            Forward(title: "Continue") { go(.how) }
                .padding(.top, 28)
            Button("Skip") { store.endOnboarding() }
                .buttonStyle(.plain)
                .clickable()
                .font(.system(size: 13, weight: .medium))
                .foregroundColor(Theme.inkSecondary)
                .padding(.top, 16)
        }
    }

    // MARK: the model

    private var pickedChoice: ModelChoice? {
        store.choices.first { $0.id == picked }
    }

    /// A choice that cannot run on this Mac and has nothing to set that
    /// would let it: shown, and not to be picked.
    private func unavailable(_ choice: ModelChoice) -> Bool {
        !choice.ready && choice.envVars.isEmpty
    }

    /// Whether what a choice needs is there: kept already, or typed here.
    private func complete(_ choice: ModelChoice) -> Bool {
        guard !unavailable(choice) else { return false }
        if choice.ready { return true }
        return choice.envVars.allSatisfy { envVar in
            !envVar.required || envVar.isSet || !typed(envVar.name).isEmpty
        }
    }

    private func typed(_ name: String) -> String {
        (drafts[name] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// The one in use, where there is one; else the first that needs nothing
    /// and has something of its own on this Mac: the model here, or a
    /// provider whose key is kept. One that is ready only for what it falls
    /// back on is there to be picked, and is not picked for anybody: what
    /// this Mac does is not sent to a provider nobody chose.
    private func pickFirst() {
        guard pickedChoice == nil else { return }
        picked = (store.choices.first { $0.current } ?? store.choices.first { $0.ready && !$0.readyUnasked })?.id
    }

    private var model: some View {
        VStack(spacing: 0) {
            SymbolTile(name: "sparkles")
            Heading(
                title: "Choose a model",
                detail: "A model reads what each program did and flags what looks wrong. An API key is kept in your Login Keychain, and nowhere else."
            )
            .padding(.top, 14)

            Card {
                if store.choices.isEmpty {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Asking tangent which models this Mac can use…")
                            .font(.system(size: 12.5))
                            .foregroundColor(Theme.inkSecondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 26)
                } else {
                    ForEach(Array(store.choices.enumerated()), id: \.element.id) { index, choice in
                        if index > 0 { Divider().padding(.leading, 46) }
                        ModelRow(
                            choice: choice,
                            picked: choice.id == picked,
                            unavailable: unavailable(choice),
                            drafts: $drafts
                        ) { picked = choice.id }
                    }
                }
            }
            .padding(.top, 20)

        }
        .onAppear(perform: pickFirst)
        .onChange(of: store.choices.count) { _, _ in pickFirst() }
    }

    private var modelWays: some View {
        VStack(spacing: 10) {
            if let said = store.lastErrorMessage {
                Text(said)
                    .font(.system(size: 12))
                    .foregroundColor(Theme.crimson)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 520)
            }
            HStack(spacing: 10) {
                Backward { go(.how) }
                Forward(title: "Continue") {
                    guard let choice = pickedChoice else { return }
                    // kept, and not started: the next page starts it, where
                    // macOS asks about the background
                    store.saveKeyAndActivate(choice: choice, values: drafts, activate: false)
                    if store.lastErrorMessage == nil { go(.permissions) }
                }
                .disabled(!(pickedChoice.map(complete) ?? false))
            }
        }
    }

    // MARK: the permissions

    /// What `tangent` is run with to start watching: the choice picked on
    /// the page before, or the one already kept.
    private var startArgs: [String] {
        if let choice = pickedChoice, !choice.current { return choice.args }
        return ["up"]
    }

    /// Full Disk Access is granted: the sensor reads, or, before it runs,
    /// the app does. A sensor that runs and says it may not is believed
    /// over the app.
    private var diskGranted: Bool {
        store.watches || (asked.disk && !store.needsFda)
    }

    /// System Settings is open at Login Items, or was, and Tangent's switch
    /// there is still off: its jobs are registered and wait for it. Where
    /// the row is in that page is said under this one, in words: macOS
    /// opens the page at its top with Tangent far down it, nothing can be
    /// dragged there or switched from here, and a picture of the switch
    /// read as the switch itself.
    private var waitsForItsSwitch: Bool {
        (store.needsApproval || store.busyAction != nil) && !(store.sensorOn || store.isAlive)
    }

    /// Everything asked for is granted, and the watch has not said it
    /// watches yet: it takes a few seconds to.
    private var starting: Bool {
        (store.sensorOn || store.isAlive) && diskGranted && !store.watches && store.busyAction == nil
    }

    private var permissions: some View {
        VStack(spacing: 0) {
            SymbolTile(name: "hand.raised.fill")
            Heading(
                title: "Let Tangent watch",
                detail: "macOS asks you before a program may run in the background, see what other programs do, or notify you."
            )
            .padding(.top, 14)

            Card {
                PermissionRow(
                    symbol: "arrow.triangle.2.circlepath",
                    title: "Run in the background",
                    detail: "Starts with this Mac. macOS has you switch it on."
                ) {
                    if store.sensorOn || store.isAlive {
                        Chip(text: "On", granted: true)
                    } else if store.busyAction != nil || store.needsApproval {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            // System Settings is slow to open at Login Items:
                            // until Tangent's jobs wait there, that is the wait
                            Text(store.needsApproval ? "Waiting for its switch" : "Opening System Settings…")
                                .font(.system(size: 12))
                                .foregroundColor(Theme.inkSecondary)
                        }
                    } else {
                        Grant(title: "Turn On…") { store.onRunCLI?(startArgs, "Starting…") }
                    }
                }
                if waitsForItsSwitch {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("In System Settings, under General → Login Items & Extensions, scroll down to Tangent under “Allow in the Background” and switch it on. The list is in alphabetical order.")
                            .font(.system(size: 12))
                            .foregroundColor(Theme.inkSecondary)
                            .lineSpacing(2)
                            .fixedSize(horizontal: false, vertical: true)
                        // System Settings that was closed, or that quit, is
                        // opened there again: the button that opened it is
                        // a spinner by now
                        if store.needsApproval {
                            Grant(title: "Open System Settings Again") { openLoginItems() }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, 62)
                    .padding(.trailing, 16)
                    .padding(.bottom, 14)
                }
                Divider().padding(.leading, 62)
                PermissionRow(
                    symbol: "externaldrive",
                    title: "Full Disk Access",
                    detail: "Lets the sensor see which files programs open."
                ) {
                    if diskGranted {
                        Chip(text: "Granted", granted: true)
                    } else {
                        Grant(title: "Grant…") { asked.askForDisk { store.onOpenFDA?() } }
                    }
                }
                if (asked.diskAsked || store.needsFda) && !diskGranted {
                    DragIn()
                        .padding(.leading, 62)
                        .padding(.trailing, 16)
                        .padding(.bottom, 14)
                }
                Divider().padding(.leading, 62)
                PermissionRow(
                    symbol: "bell",
                    title: "Notifications",
                    detail: "Optional. Tells you the moment a session is flagged."
                ) {
                    if asked.allowed {
                        Chip(text: "Allowed", granted: true)
                    } else {
                        Grant(title: "Allow…") { asked.ask() }
                    }
                }
            }
            .padding(.top, 20)

            if let said = store.lastErrorMessage {
                Failure(what: said)
                    .padding(.top, 12)
            } else if starting {
                HStack(spacing: 7) {
                    ProgressView().controlSize(.small)
                    Text("Starting to watch…")
                        .font(.system(size: 12.5))
                        .foregroundColor(Theme.inkSecondary)
                }
                .padding(.top, 14)
            }
        }
        .onAppear { asked.watch() }
        .onDisappear { asked.stop() }
    }

    private var permissionsWays: some View {
        VStack(spacing: 12) {
            HStack(spacing: 10) {
                Backward { go(.model) }
                Forward(title: "Continue") { go(.done) }
                    .disabled(!store.watches)
            }
            if !store.watches {
                Button("Finish later") { store.endOnboarding() }
                    .buttonStyle(.plain)
                    .clickable()
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(Theme.inkSecondary)
            }
        }
    }

    // MARK: what it does

    /// What Tangent does, shown on a made-up program (howitworks.swift),
    /// before anything is asked: the model it is about to ask for is the
    /// one that reads, and the permissions are for the watching.
    private var how: some View {
        HowItWorks()
    }

    private var howWays: some View {
        HStack(spacing: 10) {
            Backward { go(.welcome) }
            Forward(title: "Continue") { go(.model) }
        }
    }

    // MARK: done

    private var done: some View {
        VStack(spacing: 0) {
            SymbolTile(name: "checkmark", tint: Theme.emerald)
            Heading(
                title: "Tangent is watching this Mac",
                detail: "It stays in the menu bar, and tells you when a session is flagged."
            )
            .padding(.top, 16)
            Forward(title: "Open Tangent", arrow: false) { store.endOnboarding() }
                .padding(.top, 28)
            Button("Run a drill to see it in action") {
                store.endOnboarding()
                store.drill.begin("agent")
            }
            .buttonStyle(.plain)
            .clickable()
            .font(.system(size: 13, weight: .medium))
            .foregroundColor(Theme.inkSecondary)
            .padding(.top, 16)
        }
    }
}

// MARK: what the pages are made of

/// A page's name, and a sentence or two under it.
private struct Heading: View {
    let title: String
    let detail: String

    var body: some View {
        VStack(spacing: 9) {
            Text(title)
                .font(.system(size: 28, weight: .bold))
                .tracking(-0.55)
                .foregroundColor(Theme.ink)
            Text(detail)
                .font(.system(size: 14.5))
                .foregroundColor(Theme.inkSecondary)
                .multilineTextAlignment(.center)
                .lineSpacing(3.5)
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: 470)
        }
    }
}

/// A page's picture: a symbol on a tile, as the app's icon is a mark on one.
private struct SymbolTile: View {
    let name: String
    var tint: Color = Theme.ink

    var body: some View {
        RoundedRectangle(cornerRadius: 16, style: .continuous)
            .fill(Theme.surface)
            .overlay(
                RoundedRectangle(cornerRadius: 16, style: .continuous)
                    .stroke(Theme.hairlineStrong, lineWidth: 1)
            )
            .frame(width: 58, height: 58)
            .overlay(
                Image(systemName: name)
                    .font(.system(size: 23, weight: .semibold))
                    .foregroundColor(tint)
            )
    }
}

/// What a page has to choose from or to grant, in one rounded box.
private struct Card<Content: View>: View {
    @ViewBuilder var content: Content

    var body: some View {
        VStack(spacing: 0) { content }
            .frame(maxWidth: .infinity)
            .background(Theme.surface)
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 14, style: .continuous)
                    .stroke(Theme.hairline, lineWidth: 1)
            )
    }
}

/// On to the next page.
private struct Forward: View {
    let title: String
    var arrow = true
    let action: () -> Void
    @Environment(\.isEnabled) private var enabled

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Text(title)
                    .font(.system(size: 14.5, weight: .semibold))
                if arrow {
                    Image(systemName: "arrow.right")
                        .font(.system(size: 12.5, weight: .bold))
                }
            }
            .foregroundColor(Theme.primaryBtnFg)
            .padding(.horizontal, 22)
            .frame(height: 40)
            .background(Theme.primaryBtnBg.opacity(enabled ? 1 : 0.28))
            .clipShape(Capsule())
        }
        .buttonStyle(.plain)
        .clickable()
        .keyboardShortcut(.defaultAction)
    }
}

/// Back to the page before.
private struct Backward: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "arrow.left")
                .font(.system(size: 12.5, weight: .bold))
                .foregroundColor(Theme.ink)
                .frame(width: 40, height: 40)
                .background(Theme.surfaceHover)
                .clipShape(Circle())
        }
        .buttonStyle(.plain)
        .clickable()
        .accessibilityLabel("Back")
    }
}

/// What is asked of macOS, in a row: what it is, why, and where it stands.
private struct PermissionRow<Standing: View>: View {
    let symbol: String
    let title: String
    let detail: String
    @ViewBuilder var standing: Standing

    var body: some View {
        HStack(alignment: .center, spacing: 12) {
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .fill(Theme.canvas)
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .stroke(Theme.hairline, lineWidth: 1)
                )
                .frame(width: 34, height: 34)
                .overlay(
                    Image(systemName: symbol)
                        .font(.system(size: 14.5, weight: .medium))
                        .foregroundColor(Theme.ink)
                )
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 13.5, weight: .semibold))
                    .foregroundColor(Theme.ink)
                Text(detail)
                    .font(.system(size: 12.5))
                    .foregroundColor(Theme.inkSecondary)
                    .lineSpacing(2.5)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            standing
                .fixedSize()
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
    }
}

/// What went wrong when a button was pressed, under the buttons: that
/// Tangent did not start, what `tangent` said of it, and that the button is
/// still there. What it said can be selected, to be sent to whoever asks.
private struct Failure: View {
    let what: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .font(.system(size: 13))
                .foregroundColor(Theme.crimson)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: 4) {
                Text("Tangent could not start. Turn On… tries again.")
                    .font(.system(size: 12.5, weight: .semibold))
                    .foregroundColor(Theme.ink)
                Text(what)
                    .font(.system(size: 11.5))
                    .foregroundColor(Theme.inkSecondary)
                    .lineSpacing(2)
                    .lineLimit(6)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.crimson.opacity(0.07))
        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 11, style: .continuous)
                .stroke(Theme.crimson.opacity(0.28), lineWidth: 1)
        )
    }
}

/// Where something asked for stands: granted, or not yet.
private struct Chip: View {
    let text: String
    let granted: Bool

    var body: some View {
        HStack(spacing: 4) {
            if granted {
                Image(systemName: "checkmark")
                    .font(.system(size: 9.5, weight: .bold))
            }
            Text(text)
                .font(.system(size: 12, weight: .semibold))
        }
        .foregroundColor(granted ? Theme.emerald : Theme.inkTertiary)
        .padding(.horizontal, 10)
        .padding(.vertical, 5)
        .background(granted ? Theme.emerald.opacity(0.13) : Color.clear)
        .clipShape(Capsule())
        .overlay(Capsule().stroke(granted ? Color.clear : Theme.hairlineStrong, lineWidth: 1))
    }
}

/// The button that asks macOS, or opens System Settings where it is asked.
private struct Grant: View {
    let title: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundColor(Theme.ink)
                .padding(.horizontal, 13)
                .padding(.vertical, 6)
                .background(Theme.canvas)
                .clipShape(Capsule())
                .overlay(Capsule().stroke(Theme.hairlineStrong, lineWidth: 1))
        }
        .buttonStyle(.plain)
        .clickable()
    }
}

/// What to do in System Settings' list, and Tangent to be dragged into
/// it: the other way to grant Full Disk Access, and the only one on a Mac
/// whose list does not have Tangent in it yet.
private struct DragIn: View {
    var body: some View {
        HStack(spacing: 10) {
            AppToDrag()
                .frame(width: 34, height: 34)
                .help("Drag into the list in System Settings")
            Text("Turn Tangent on in the list, or drag this icon into it. If macOS offers to quit and reopen Tangent, Later is fine: its sensor is what reads, and it tries again by itself.")
                .font(.system(size: 12))
                .foregroundColor(Theme.inkSecondary)
                .lineSpacing(2)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .background(Theme.canvas)
        .clipShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .stroke(Theme.hairline, lineWidth: 1)
        )
    }
}

/// Tangent's icon as something that is dragged: the app itself, as Finder
/// would hand it over. It is AppKit's own drag and not SwiftUI's `onDrag`
/// because the window is moved by its background, and a press on a SwiftUI
/// view is a press on the background: the icon took the whole window with it.
private struct AppToDrag: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView { Source() }
    func updateNSView(_ view: NSView, context: Context) {}

    private final class Source: NSView, NSDraggingSource {
        private let icon = NSWorkspace.shared.icon(forFile: Bundle.main.bundlePath)

        // a press here starts a drag of the icon, never a move of the window
        override var mouseDownCanMoveWindow: Bool { false }

        override func draw(_ dirtyRect: NSRect) {
            icon.draw(in: bounds)
        }

        override func mouseDown(with event: NSEvent) {}

        override func mouseDragged(with event: NSEvent) {
            let item = NSDraggingItem(pasteboardWriter: Bundle.main.bundleURL as NSURL)
            item.setDraggingFrame(bounds, contents: icon)
            beginDraggingSession(with: [item], event: event, source: self)
        }

        func draggingSession(
            _ session: NSDraggingSession,
            sourceOperationMaskFor context: NSDraggingContext
        ) -> NSDragOperation {
            [.copy, .link, .generic]
        }
    }
}

extension ModelChoice {
    /// Ready with nothing kept for it on this Mac: Bedrock, whose profile
    /// is `default` where none is named, and which `tangent` therefore
    /// calls ready on a Mac that has never heard of AWS.
    var readyUnasked: Bool {
        ready && !envVars.isEmpty && !envVars.contains { $0.isSet }
    }
}

/// One way to judge this Mac, to be picked: and, picked, what it still
/// needs typed.
private struct ModelRow: View {
    let choice: ModelChoice
    let picked: Bool
    let unavailable: Bool
    @Binding var drafts: [String: String]
    let pick: () -> Void

    /// What is asked for under a picked row: a key that is not kept yet.
    private var asks: [ProviderEnvVar] {
        choice.ready ? [] : choice.envVars
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 12) {
                ZStack {
                    Circle()
                        .stroke(picked ? Theme.ink : Theme.hairlineStrong, lineWidth: 1.5)
                        .frame(width: 18, height: 18)
                    if picked {
                        Circle()
                            .fill(Theme.ink)
                            .frame(width: 9, height: 9)
                    }
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(choice.name)
                        .font(.system(size: 13.5, weight: .semibold))
                        .foregroundColor(Theme.ink)
                    Text(choice.models)
                        .font(.system(size: 12.5))
                        .foregroundColor(Theme.inkSecondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                said
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .contentShape(Rectangle())
            .onTapGesture { if !unavailable { pick() } }
            .clickable()
            .disabled(unavailable)

            if picked && !asks.isEmpty {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(asks) { envVar in
                        VStack(alignment: .leading, spacing: 5) {
                            Group {
                                if envVar.secret {
                                    SecureField("Paste \(envVar.name)", text: draft(envVar.name))
                                } else {
                                    TextField(envVar.value ?? envVar.name, text: draft(envVar.name))
                                }
                            }
                            .textFieldStyle(.plain)
                            .font(.system(size: 13, design: .monospaced))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(Theme.canvas)
                            .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                            .overlay(
                                RoundedRectangle(cornerRadius: 7, style: .continuous)
                                    .stroke(Theme.hairlineStrong, lineWidth: 1)
                            )
                            if !envVar.description.isEmpty {
                                Text(envVar.description)
                                    .font(.system(size: 11.5))
                                    .foregroundColor(Theme.inkTertiary)
                            }
                        }
                    }
                }
                .padding(.leading, 46)
                .padding(.trailing, 16)
                .padding(.bottom, 14)
            }
        }
        .opacity(unavailable ? 0.45 : 1)
        .background(picked ? Theme.selection : Color.clear)
        .accessibilityAddTraits(.isButton)
    }

    /// What a row says of itself at its far end: that it needs nothing
    /// more, or what stands in its way.
    @ViewBuilder
    private var said: some View {
        if choice.readyUnasked {
            // not "Ready": nothing here says the profile is there, or that
            // its account is served these models
            Text("Uses your AWS profile “default”")
                .font(.system(size: 12))
                .foregroundColor(Theme.inkTertiary)
                .lineLimit(1)
        } else if choice.ready {
            HStack(spacing: 4) {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 11))
                    .foregroundColor(Theme.emerald)
                Text(choice.envVars.contains { $0.secret } ? "Key found in Keychain" : "Ready")
                    .font(.system(size: 12))
                    .foregroundColor(Theme.inkSecondary)
            }
        } else if let note = choice.note, unavailable {
            Text(note)
                .font(.system(size: 12))
                .foregroundColor(Theme.inkTertiary)
                .lineLimit(1)
        } else if !picked {
            Text("Needs a key")
                .font(.system(size: 12))
                .foregroundColor(Theme.inkTertiary)
        }
    }

    private func draft(_ name: String) -> Binding<String> {
        Binding(
            get: { drafts[name] ?? "" },
            set: { drafts[name] = $0 }
        )
    }
}
