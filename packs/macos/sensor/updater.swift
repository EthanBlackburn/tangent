// updater.swift: Tangent's updates, as the menu bar has them.
//
// A Tangent that was installed from its disk image fetches the next one
// itself: Sparkle looks at the appcast once a day, and a newer Tangent is
// said in the window and the menu, with a button that has Sparkle show what
// it found and install it. Nothing is installed that was not asked for.
//
// Sparkle is in Contents/Frameworks, behind libTangentUpdates.dylib
// (updates.swift), and only the menu bar opens it: the sensor, which is this
// same program as root, never loads it. A build that is not a release has no
// SUFeedURL (build.sh), and has no updates: it is not what the appcast offers.
//
// What it does when an update is installed is nothing: the app is replaced
// where it stands, and the menu bar, the watch and the sensor each end for
// the new one (replaced.swift).

import AppKit
import Foundation

/// Where it is kept that a newer Tangent is to be had, from one menu bar to
/// the next: Sparkle says so when it looks, which is once a day.
private let foundKey = "updateFound"

final class Updater {
    static let shared = Updater()

    /// Told the version that is to be had, or nil: on the main thread.
    var onFound: ((String?) -> Void)?

    private var check: (@convention(c) () -> Void)?
    private var checks: (@convention(c) () -> Bool)?

    /// Whether this Tangent can be updated: it is a release, and Sparkle is
    /// where it should be.
    var isOn: Bool { check != nil }

    /// Whether it looks by itself, daily.
    var looksByItself: Bool { checks?() ?? false }

    /// This Tangent's version.
    static var running: String {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""
    }

    /// The newer version that is to be had, as the last look left it. One
    /// that is not newer than this Tangent was installed since, and is
    /// forgotten.
    var found: String? {
        guard let kept = UserDefaults.standard.string(forKey: foundKey) else { return nil }
        if kept.compare(Self.running, options: .numeric) != .orderedDescending {
            UserDefaults.standard.removeObject(forKey: foundKey)
            return nil
        }
        return kept
    }

    /// Opens Sparkle and starts it. Later than the menu bar itself: one that
    /// launchd starts in the middle of an update, from the app that is on
    /// its way out, has ended by then (replaced.swift) and never starts a
    /// second Sparkle beside the one that is installing.
    func start(after delay: TimeInterval = 20) {
        guard Bundle.main.object(forInfoDictionaryKey: "SUFeedURL") != nil,
              let frameworks = Bundle.main.privateFrameworksPath
        else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [self] in
            let path = (frameworks as NSString).appendingPathComponent("libTangentUpdates.dylib")
            guard let lib = dlopen(path, RTLD_NOW | RTLD_LOCAL),
                  let start = dlsym(lib, "tangent_updates_start"),
                  let check = dlsym(lib, "tangent_updates_check"),
                  let checks = dlsym(lib, "tangent_updates_checks")
            else {
                warn("updates are off: " + String(cString: dlerror()))
                return
            }
            typealias Found = @convention(c) (UnsafePointer<CChar>?) -> Void
            let found: Found = { version in
                let version = version.map { String(cString: $0) }
                DispatchQueue.main.async { Updater.shared.say(version) }
            }
            unsafeBitCast(start, to: (@convention(c) (Found) -> Void).self)(found)
            self.check = unsafeBitCast(check, to: (@convention(c) () -> Void).self)
            self.checks = unsafeBitCast(checks, to: (@convention(c) () -> Bool).self)
            onFound?(self.found)
        }
    }

    private func say(_ version: String?) {
        if let version {
            UserDefaults.standard.set(version, forKey: foundKey)
        } else {
            UserDefaults.standard.removeObject(forKey: foundKey)
        }
        onFound?(found)
    }

    /// Looks now, and has Sparkle show what it finds: in front, since
    /// Tangent has no Dock icon to bring its windows forward by.
    func checkNow() {
        guard let check else { return }
        NSApp.activate(ignoringOtherApps: true)
        check()
    }
}
