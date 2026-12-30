// updates.swift: Sparkle, for the menu bar alone. Built apart from
// tangent-sensor, as Contents/Frameworks/libTangentUpdates.dylib (build.sh).
//
// Sparkle fetches Tangent's appcast, checks that the image it names was
// signed with Tangent's key (Info.plist's SUPublicEDKey) and by the same
// Developer ID, puts the new app where the old one is, and shows the window
// that asks first.
//
// It is not linked into tangent-sensor, because tangent-sensor is also the
// sensor, which runs as root: a framework linked into it is loaded by every
// process that is it, whether it is used or not. This file is what links
// Sparkle, and the menu bar opens it when it starts (updater.swift), so the
// sensor never loads either.
//
// What the app is given is three functions in C's names, since there is no
// header between the two:
//
//   tangent_updates_start(found)   starts Sparkle; `found` is told a version
//                                  that is to be had, or nil once it is not
//   tangent_updates_check()        looks now, and shows Sparkle's window
//   tangent_updates_checks()       whether it looks by itself, daily

import AppKit
import Sparkle

private final class Updates: NSObject, SPUUpdaterDelegate, SPUStandardUserDriverDelegate {
    var controller: SPUStandardUpdaterController?
    var found: (@convention(c) (UnsafePointer<CChar>?) -> Void)?

    private func tell(_ version: String?) {
        if let version {
            version.withCString { found?($0) }
        } else {
            found?(nil)
        }
    }

    // Tangent has no Dock icon and is seldom what the person is looking at,
    // and when it is, that may be its first run. An update found by the
    // daily look is said in Tangent's own window and menu (the app's
    // `found`), and Sparkle's window is not put in front of anything: it is
    // opened from what Tangent says.
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverShouldHandleShowingScheduledUpdate(
        _ update: SUAppcastItem,
        andInImmediateFocus immediateFocus: Bool
    ) -> Bool {
        false
    }

    func standardUserDriverWillHandleShowingUpdate(
        _ handleShowingUpdate: Bool,
        forUpdate update: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        tell(update.displayVersionString)
    }

    /// Nothing newer is to be had, the one found before included: its
    /// release may have been taken back.
    func updaterDidNotFindUpdate(_ updater: SPUUpdater) {
        tell(nil)
    }

    /// Skipped, it is not to be had as far as the person is concerned.
    func updater(
        _ updater: SPUUpdater,
        userDidMake choice: SPUUserUpdateChoice,
        forUpdate updateItem: SUAppcastItem,
        state: SPUUserUpdateState
    ) {
        if choice == .skip { tell(nil) }
    }
}

private let updates = Updates()

@_cdecl("tangent_updates_start")
public func tangentUpdatesStart(_ found: @convention(c) (UnsafePointer<CChar>?) -> Void) {
    guard updates.controller == nil else { return }
    updates.found = found
    updates.controller = SPUStandardUpdaterController(
        startingUpdater: true,
        updaterDelegate: updates,
        userDriverDelegate: updates
    )
}

@_cdecl("tangent_updates_check")
public func tangentUpdatesCheck() {
    updates.controller?.checkForUpdates(nil)
}

@_cdecl("tangent_updates_checks")
public func tangentUpdatesChecks() -> Bool {
    updates.controller?.updater.automaticallyChecksForUpdates ?? false
}
