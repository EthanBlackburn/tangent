// replaced.swift: a job launchd keeps running ends when the app is replaced.
//
// Tangent.app is replaced where it stands: by a newer one dragged over it, by
// `brew upgrade`, by an update. What was running goes on running, from a file
// that is no longer in the app: the sensor as root, the menu bar and the
// watch, each of the version before, until the Mac is next restarted.
//
// A job that finds the program at its own path is no longer the one it was
// started from ends itself. launchd, which keeps each of them alive, starts
// it again, and what it starts is the new one. Nothing is asked of macOS and
// nothing is registered again: the jobs are the same jobs.
//
// Only a job launchd runs does this. Ended, anything else would stay ended.
//
// And only for a program that is Tangent's: signed by the same team, under
// the same name. The app is the person's own to write, so what is put in it
// may be anyone's, and launchd starts no other team's program as the sensor
// (jobs/'s SpawnConstraint): a sensor that ended for one would leave none.

import Foundation
import Security

/// What tells the file at a path from another put in its place, and one
/// that is still being written from one that is whole.
private struct ProgramFile: Equatable {
    let device: dev_t
    let inode: ino_t
    let size: off_t
    let changed: timespec

    static func == (a: ProgramFile, b: ProgramFile) -> Bool {
        a.device == b.device && a.inode == b.inode && a.size == b.size
            && a.changed.tv_sec == b.changed.tv_sec && a.changed.tv_nsec == b.changed.tv_nsec
    }

    func isSameFile(as other: ProgramFile) -> Bool {
        device == other.device && inode == other.inode
    }

    init?(at path: String) {
        var s = stat()
        guard stat(path, &s) == 0 else { return nil }
        device = s.st_dev
        inode = s.st_ino
        size = s.st_size
        changed = s.st_mtimespec
    }
}

/// The program this process is, as it was when the process started.
private let ownPath = Bundle.main.executablePath
private let startedFrom = ownPath.flatMap(ProgramFile.init(at:))

/// Who signed this process's program, as what a new one is held to.
private enum Signer {
    /// A team: the new program is that team's, under the same name.
    case team(SecRequirement)
    /// Nobody, as a build signed ad hoc: there is no one to hold it to.
    case nobody
    /// It could not be read, and no program is taken for Tangent's.
    case unknown
}

private let signer: Signer = {
    var code: SecCode?
    var onDisk: SecStaticCode?
    var info: CFDictionary?
    guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
          SecCodeCopyStaticCode(code, [], &onDisk) == errSecSuccess, let onDisk,
          SecCodeCopySigningInformation(onDisk, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let said = info as? [String: Any],
          let name = said[kSecCodeInfoIdentifier as String] as? String
    else { return .unknown }
    guard let team = said[kSecCodeInfoTeamIdentifier as String] as? String else { return .nobody }
    var held: SecRequirement?
    let text = "anchor apple generic and identifier \"\(name)\" and certificate leaf[subject.OU] = \"\(team)\""
    guard SecRequirementCreateWithString(text as CFString, [], &held) == errSecSuccess, let held else { return .unknown }
    return .team(held)
}()

/// Whether the program at `path` is Tangent's, and whole. The rest of the
/// app is not looked at: it may still be on its way.
private func isTangents(_ path: String) -> Bool {
    switch signer {
    case .nobody: return true
    case .unknown: return false
    case .team(let held):
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code
        else { return false }
        let how = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSDoNotValidateResources)
        return SecStaticCodeCheckValidity(code, how, held) == errSecSuccess
    }
}

/// Whether the program at this process's path is another of Tangent's than
/// the one it was started from, now. A path with nothing at it is not another file:
/// that is the moment between the old app going and the new one arriving.
func programWasReplaced() -> Bool {
    guard let ownPath, let startedFrom, let now = ProgramFile(at: ownPath) else { return false }
    return !now.isSameFile(as: startedFrom) && isTangents(ownPath)
}

/// Whether launchd runs this process as `job`: it names the job to what it
/// starts.
func isLaunchdJob(_ job: String) -> Bool {
    ProcessInfo.processInfo.environment["XPC_SERVICE_NAME"] == job
}

private var replacedTimers: [DispatchSourceTimer] = []

/// Has `end` run, once, when this process's program has been replaced.
/// Looked for every five seconds, and taken for replaced only when the new
/// file was the same at the look before: an app that is being copied into
/// place has a program that is not whole yet, and is not started on. One
/// that is not Tangent's is said once, and looked at again each time: its
/// Info.plist, which the signature covers, may come after it.
func endWhenReplaced(on queue: DispatchQueue, end: @escaping () -> Void) {
    guard let ownPath, let startedFrom else { return }
    _ = signer // read while the program here is still this one
    var last: ProgramFile?
    var said = false
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now() + 5, repeating: 5)
    timer.setEventHandler {
        let now = ProgramFile(at: ownPath)
        defer { last = now }
        guard let now, !now.isSameFile(as: startedFrom), now == last else { return }
        guard isTangents(ownPath) else {
            if !said { warn("the program at \(ownPath) was replaced by one that is not Tangent's: going on as this one") }
            said = true
            return
        }
        timer.cancel()
        end()
    }
    timer.resume()
    replacedTimers.append(timer)
}
