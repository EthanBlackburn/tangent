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

import Foundation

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

/// Whether the program at this process's path is another file than the one
/// it was started from, now. A path with nothing at it is not another file:
/// that is the moment between the old app going and the new one arriving.
func programWasReplaced() -> Bool {
    guard let ownPath, let startedFrom, let now = ProgramFile(at: ownPath) else { return false }
    return !now.isSameFile(as: startedFrom)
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
/// place has a program that is not whole yet, and is not started on.
func endWhenReplaced(on queue: DispatchQueue, end: @escaping () -> Void) {
    guard let ownPath, let startedFrom else { return }
    var last: ProgramFile?
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now() + 5, repeating: 5)
    timer.setEventHandler {
        let now = ProgramFile(at: ownPath)
        defer { last = now }
        guard let now, !now.isSameFile(as: startedFrom), now == last else { return }
        timer.cancel()
        end()
    }
    timer.resume()
    replacedTimers.append(timer)
}
