// hash.swift: the script a shell or an interpreter was started on, by what
// is in it.
//
// A signature says who made `bash` or `node` and nothing of the file it was
// handed, so a script has no identity of its own in the capture: the same
// path may hold other lines by the next start. Its hash is that identity. An
// exec of a shell or an interpreter carries, beside eslogger's fields,
//
//   "hashes": {"/Users/a/bin/backup.sh": "<sha256, in hex>"}
//
// with the file the kernel started it on (`script`, a `#!` file) and each of
// the first few arguments that names a file, by the path as the argument and
// the working directory give it. Which of them is the script is plugin
// macos's to say: it reads the arguments as the interpreter does. Only the
// hash leaves this file.
//
// The file is read after the exec, so it says what the file held a moment
// after the start. A file that is gone by then, is not a plain file or is
// over `scriptBytes` has no hash, and the plugins take a script without one
// as they took every script before: never known.

import CryptoKit
import Foundation

/// Shells and interpreters, by the name of their file: the programs plugin
/// macos names by their script (`interpreter` in ../src/lib.rs).
func runsScripts(_ executable: String) -> Bool {
    let base = executable.split(separator: "/").last.map(String.init) ?? executable
    let named: Set<String> = [
        "node", "bun", "deno", "ruby", "perl", "osascript", "sh", "bash", "zsh", "dash", "Python",
    ]
    return named.contains(base) || base.hasPrefix("python")
}

/// A script past this size has no hash: a megabyte is more than a person or
/// a package writes as one, and the read is in the way of the next event.
let scriptBytes = 1 << 20

/// The most files of one exec that are hashed. The script follows the
/// interpreter's own flags, a few of which name a file (`--require`).
let scriptFiles = 4

/// An argument longer than this names no file: it is code (`-c`'s).
let scriptPathBytes = 1024

/// The path an argument names, as plugin macos joins it (`script_at` in
/// ../src/lib.rs): as it is when it starts at the root, else under the
/// working directory, without its leading `./`.
func scriptPath(_ arg: String, cwd: String?) -> String? {
    if arg.hasPrefix("/") { return arg }
    guard let cwd, !cwd.isEmpty else { return nil }
    var rel = Substring(arg)
    while rel.hasPrefix("./") { rel = rel.dropFirst(2) }
    var dir = Substring(cwd)
    while dir.hasSuffix("/") { dir = dir.dropLast() }
    return "\(dir)/\(rel)"
}

final class ScriptHashes {
    /// A file as it was when it was hashed: the same file changed has
    /// another time or size, and a new file at its path another number.
    private struct Seen: Hashable {
        let device: Int32, file: UInt64, size: Int64, sec: Int, nsec: Int
    }

    private var known: [Seen: String] = [:]
    private let lock = NSLock()

    /// The hash of the plain file at `path`, read once for each state of it.
    func hash(_ path: String) -> String? {
        // not held by a pipe or a device that a path was swapped for
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { close(fd) }
        var st = stat()
        guard fstat(fd, &st) == 0, st.st_mode & S_IFMT == S_IFREG, st.st_size <= off_t(scriptBytes)
        else { return nil }
        let seen = Seen(
            device: st.st_dev, file: UInt64(st.st_ino), size: Int64(st.st_size),
            sec: st.st_mtimespec.tv_sec, nsec: st.st_mtimespec.tv_nsec)
        lock.lock()
        defer { lock.unlock() }
        if let hex = known[seen] { return hex }
        var sha = SHA256()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        var total = 0
        while true {
            let n = buffer.withUnsafeMutableBytes { read(fd, $0.baseAddress, $0.count) }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 { break }
            total += n
            // it grew while it was read: what it holds is not settled
            if total > scriptBytes { return nil }
            buffer.withUnsafeBytes { sha.update(bufferPointer: UnsafeRawBufferPointer(rebasing: $0[0..<n])) }
        }
        let hex = sha.finalize().map { String(format: "%02x", $0) }.joined()
        // a build tree's scripts come and go: start over before it is large
        if known.count >= 4096 { known.removeAll(keepingCapacity: true) }
        known[seen] = hex
        return hex
    }

    /// The hashes for an exec, by path; none for a program that is no shell
    /// or interpreter.
    func of(executable: String, args: [String], cwd: String?, script: String?) -> [String: String] {
        guard runsScripts(executable) else { return [:] }
        var out: [String: String] = [:]
        if let script, !script.isEmpty, let hex = hash(script) { out[script] = hex }
        for arg in args.dropFirst() {
            if out.count >= scriptFiles { break }
            if arg.isEmpty || arg.hasPrefix("-") || arg.utf8.count > scriptPathBytes { continue }
            guard let path = scriptPath(arg, cwd: cwd), out[path] == nil else { continue }
            if let hex = hash(path) { out[path] = hex }
        }
        return out
    }
}
