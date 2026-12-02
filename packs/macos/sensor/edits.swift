// edits.swift: what was written to a file that runs on its own.
//
// Endpoint Security says a file was written and never what was written, so
// "a line was added to ~/.zshrc" reads the same whether the line sets a
// prompt or fetches a script. For the listed files that run on their own or
// steer an agent (paths.txt, the groups in `heldGroups`), a second client
// holds each write at the door (an AUTH event), clones the file as it is,
// lets the write through, and when the writer closes the file says which
// lines were added and which removed, as one more line of the capture:
//
//   {"time": ..., "process": {...}, "event": {"edit": {"target": {"path": ...},
//    "added": [...], "removed": [...], "cut": 0}}}
//
// Only the lines that changed leave this file. The clone is in a folder only
// root reads, is deleted 30 s after the last write, and the folder is
// emptied when the sensor starts and stops. A credential's file is never
// held, cloned or read.
//
// The second client hears of nothing but the listed paths: its target paths
// are muted inverted, which Endpoint Security takes as whole paths or
// folders only. A rule for a name in any folder (`/CLAUDE.md`,
// `/.git/hooks/`) is therefore turned into the paths that have that name: by
// a walk of every home at start, and from then on by the first client, which
// sees every file made or renamed. What was found is kept in
// /var/db/tangent-sensor/watched, so the next start watches it at once.

import EndpointSecurity
import Foundation

/// The groups of paths.txt whose writes are held. Not credentials: what is
/// in those is never read. Not an agent's transcripts or its extensions.
let heldGroups: Set<String> = ["persistence", "agent_settings", "agent_instructions", "agent_mcp"]

struct PathRule {
    let group: String, prefix: String, within: String, suffix: String

    /// Whether the rule is for every file of a folder found in any place
    /// (`/.git/hooks/`): the folder is watched, not each file.
    var folder: Bool { prefix.isEmpty && suffix.isEmpty && within.hasSuffix("/") }
}

/// paths.txt, which build.sh compiles in as `pathRules`, read as plugin
/// macos reads it (src/paths.rs).
let allRules: [PathRule] = pathRules.split(separator: "\n").compactMap { line in
    if line.hasPrefix("#") { return nil }
    let part = line.split(separator: "|", omittingEmptySubsequences: false)
        .map { $0.trimmingCharacters(in: .whitespaces) } + ["", "", ""]
    return PathRule(group: part[0], prefix: part[1], within: part[2], suffix: part[3])
}

/// The rule that holds a write to `path`, if one does. As in the plugin, the
/// first rule a path matches is its rule, so `~/.codex/auth.json` is a
/// credential, and not held, before it is an agent's settings.
func heldRule(_ path: String) -> PathRule? {
    var p = Substring(path)
    if p.hasPrefix("/Users/"), let slash = p.dropFirst(7).firstIndex(of: "/") {
        let name = p[p.index(p.startIndex, offsetBy: 7)..<slash]
        if !name.isEmpty && name != "Shared" { p = "~" + p[slash...] }
    }
    let rule = allRules.first { r in
        p.hasPrefix(r.prefix) && p.hasSuffix(r.suffix)
            && (r.within.isEmpty || p.dropFirst(r.prefix.count).contains(r.within))
    }
    guard let rule, heldGroups.contains(rule.group) else { return nil }
    return rule
}

/// The sensor's own process, for a client to mute: what it reads and clones
/// is no part of a capture.
func ownToken() -> audit_token_t {
    var me = audit_token_t()
    var size = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
    withUnsafeMutablePointer(to: &me) {
        $0.withMemoryRebound(to: integer_t.self, capacity: Int(size)) {
            _ = task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &size)
        }
    }
    return me
}

/// Every user's home: a folder of /Users, not a link to one, that is not the
/// shared one.
func homes() -> [String] {
    let names = (try? FileManager.default.contentsOfDirectory(atPath: "/Users")) ?? []
    return names.filter { !$0.hasPrefix(".") && $0 != "Shared" && $0 != "Guest" }.map { "/Users/" + $0 }
        .filter { var st = stat(); return lstat($0, &st) == 0 && st.st_mode & S_IFMT == S_IFDIR }
}

final class EditWatch {
    static let dir = "/var/db/tangent-sensor"
    /// A file's lines are compared up to this size, and said up to these.
    static let largest = 1 << 20, most = 40, longest = 300
    /// A clone nobody has written beside for this long is deleted.
    static let keep: TimeInterval = 30

    private enum Before {
        case clone(String)
        case nothing  // there was no file
        case unknown  // there was one, and no clone of it could be made
    }

    private let copies = EditWatch.dir + "/copies"
    private let saved = EditWatch.dir + "/watched"
    private let lock = NSLock()
    private let out = DispatchQueue(label: "tangent.edits.out")
    private let onLine: (Data) -> Void
    private var client: OpaquePointer?
    private var timer: DispatchSourceTimer?
    /// What the client hears of: a file, or a folder with its last slash.
    private var watched = Set<String>()
    /// The watched paths that were found, not listed: what `saved` holds.
    private var found = Set<String>()
    /// A listed path that is a link, by the file it leads to.
    private var listedAs: [String: String] = [:]
    private var held: [String: (before: Before, last: Date)] = [:]
    private var clones = 0

    /// Nil, with a warning, when the second client cannot be had: the capture
    /// goes on without what was written.
    init?(onLine: @escaping (Data) -> Void) {
        self.onLine = onLine
        var made: OpaquePointer?
        let result = es_new_client(&made) { [weak self] c, m in
            if let self { self.handle(c, m) } else { EditWatch.allow(c, m) }
        }
        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let made else {
            warn("no second Endpoint Security client (\(result.rawValue)): going on without what was written to files")
            return nil
        }
        client = made

        // what the sensor itself opens and clones is never held
        var me = ownToken()
        let events = [
            ES_EVENT_TYPE_AUTH_OPEN, ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK,
            ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_TRUNCATE,
            ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK,
        ]
        // nothing is heard of until a path is watched, and nothing is
        // subscribed to unless that is so: an AUTH client that hears of every
        // open on the Mac holds every open on the Mac
        guard es_mute_process(made, &me) == ES_RETURN_SUCCESS,
            es_unmute_all_target_paths(made) == ES_RETURN_SUCCESS,
            es_invert_muting(made, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS
        else {
            warn("the second Endpoint Security client could not be kept to the listed files: going on without what was written to them")
            es_delete_client(made)
            return nil
        }
        Self.emptyCopies()
        lock.lock()
        watchListed()
        watchSaved()
        lock.unlock()
        guard es_subscribe(made, events, UInt32(events.count)) == ES_RETURN_SUCCESS else {
            warn("the second Endpoint Security client was refused its events: going on without what was written to files")
            es_delete_client(made)
            return nil
        }

        let t = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        t.schedule(deadline: .now() + 10, repeating: 10)
        t.setEventHandler { [weak self] in self?.sweep() }
        t.resume()
        timer = t
        DispatchQueue.global(qos: .utility).async { [weak self] in self?.walk() }
    }

    /// From the thread that made it, as Endpoint Security asks.
    func close() {
        timer?.cancel()
        lock.lock()
        let c = client
        client = nil
        held = [:]
        lock.unlock()
        if let c {
            es_unsubscribe_all(c)
            es_delete_client(c)
        }
        Self.emptyCopies()
    }

    // MARK: what is watched

    /// Under the lock. False when it already was.
    private func watch(_ path: String) -> Bool {
        guard let client, watched.insert(path).inserted else { return false }
        let kind = path.hasSuffix("/") ? ES_MUTE_PATH_TYPE_TARGET_PREFIX : ES_MUTE_PATH_TYPE_TARGET_LITERAL
        if es_mute_path(client, path, kind) != ES_RETURN_SUCCESS {
            warn("could not watch \(path) for what is written to it")
            watched.remove(path)
            return false
        }
        return true
    }

    /// The rules that name a place: in every home, where they start `~/`.
    private func watchListed() {
        let users = homes()
        for rule in allRules where heldGroups.contains(rule.group) && !rule.prefix.isEmpty {
            let places = rule.prefix.hasPrefix("~/") ? users.map { $0 + rule.prefix.dropFirst() } : [rule.prefix]
            for place in places {
                _ = watch(place)
                // ~/.zshrc as a link into a folder of dotfiles: a write is
                // to the file it leads to, and that is the path in the event
                guard !place.hasSuffix("/"), let real = realpath(place, nil) else { continue }
                let to = String(cString: real)
                free(real)
                if to != place && heldRule(to) == nil && watch(to) { listedAs[to] = place }
            }
        }
    }

    /// What earlier runs found, where it is still there and still listed.
    private func watchSaved() {
        guard let text = try? String(contentsOfFile: saved, encoding: .utf8) else { return }
        for path in text.split(separator: "\n").map(String.init) {
            guard heldRule(path) != nil, access(path, F_OK) == 0 else { continue }
            if watch(path) { found.insert(path) }
        }
    }

    /// A path with a rule for its name in any folder is watched from now on,
    /// and remembered. False when it already was, or has no such rule.
    private func find(_ path: String) -> Bool {
        guard let rule = heldRule(path), rule.prefix.isEmpty else { return false }
        var target = path
        if rule.folder, let r = path.range(of: rule.within) { target = String(path[..<r.upperBound]) }
        lock.lock()
        defer { lock.unlock() }
        guard watch(target) else { return false }
        found.insert(target)
        let all = found.sorted().joined(separator: "\n") + "\n"
        let fd = open(saved + ".new", O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        if fd >= 0 {
            let ok = writeAll(Data(all.utf8), to: fd)
            Darwin.close(fd)
            if ok { rename(saved + ".new", saved) }
        }
        return true
    }

    /// Every home, walked once at start for the names with a rule in any
    /// folder. Other volumes and what links lead to are left alone.
    private func walk() {
        // the names a rule in any folder ends with, to pass over the rest fast
        let any = allRules.filter { heldGroups.contains($0.group) && $0.prefix.isEmpty }
        let files = any.filter { !$0.folder }.map(\.suffix)
        let folders = any.filter(\.folder).map { String($0.within.dropLast()) }
        for home in homes() {
            var roots: [UnsafeMutablePointer<CChar>?] = [strdup(home), nil]
            defer { free(roots[0]) }
            guard let tree = fts_open(&roots, FTS_PHYSICAL | FTS_NOSTAT | FTS_XDEV, nil) else { continue }
            defer { fts_close(tree) }
            while let entry = fts_read(tree) {
                lock.lock()
                let over = client == nil
                lock.unlock()
                if over { return }
                let info = Int32(entry.pointee.fts_info)
                if info == FTS_DP { continue }
                let path = String(cString: entry.pointee.fts_path)
                if info == FTS_D {
                    if folders.contains(where: path.hasSuffix) {
                        _ = find(path + "/")
                        fts_set(tree, entry, FTS_SKIP)
                    }
                } else if files.contains(where: path.hasSuffix) {
                    _ = find(path)
                }
            }
        }
    }

    /// The first client's part, called for each of its events: a file made
    /// or renamed to a name with a rule in any folder is watched from here
    /// on. Made, its lines are said when its writer closes it; renamed to a
    /// name nothing had, they are said now.
    func saw(_ m: UnsafePointer<es_message_t>) {
        switch m.pointee.event_type {
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            let path = Self.made(m.pointee.event.create)
            guard find(path) else { return }
            lock.lock()
            if held[path] == nil { held[path] = (.nothing, Date()) }
            lock.unlock()
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let e = m.pointee.event.rename
            if e.destination_type == ES_DESTINATION_TYPE_NEW_PATH {
                let path = text(e.destination.new_path.dir.pointee.path) + "/" + text(e.destination.new_path.filename)
                guard find(path) else { return }
                lock.lock()
                if held[path] == nil { held[path] = (.nothing, Date()) }
                lock.unlock()
                changed(path, m)
            } else {
                _ = find(text(e.destination.existing_file.pointee.path))
            }
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            // a file made and closed at once is closed before the second
            // client hears of its path: its lines are said from here
            guard m.pointee.event.close.modified else { return }
            let path = text(m.pointee.event.close.target.pointee.path)
            lock.lock()
            var made = false
            if let h = held[path], case .nothing = h.before { made = true }
            lock.unlock()
            if made { changed(path, m) }
        default: break
        }
    }

    // MARK: the held write

    private static func allow(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
        switch m.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN: es_respond_flags_result(c, m, UInt32.max, false)
        case ES_EVENT_TYPE_AUTH_TRUNCATE, ES_EVENT_TYPE_AUTH_RENAME, ES_EVENT_TYPE_AUTH_UNLINK:
            es_respond_auth_result(c, m, ES_AUTH_RESULT_ALLOW, false)
        default: break
        }
    }

    private func handle(_ c: OpaquePointer, _ m: UnsafePointer<es_message_t>) {
        let e = m.pointee.event
        switch m.pointee.event_type {
        case ES_EVENT_TYPE_AUTH_OPEN:
            if e.open.fflag & FWRITE != 0 { hold(text(e.open.file.pointee.path)) }
        case ES_EVENT_TYPE_AUTH_TRUNCATE:
            hold(text(e.truncate.target.pointee.path))
        case ES_EVENT_TYPE_AUTH_RENAME:
            // the name written over, or taken: a file renamed away is the
            // capture's own rename line, and has no lines to say
            hold(Self.destination(e.rename))
        case ES_EVENT_TYPE_AUTH_UNLINK:
            hold(text(e.unlink.target.pointee.path))
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            if e.close.modified { changed(text(e.close.target.pointee.path), m) }
        case ES_EVENT_TYPE_NOTIFY_CREATE:
            let path = Self.made(e.create)
            guard isHeld(path) else { break }
            lock.lock()
            if held[path] == nil { held[path] = (.nothing, Date()) }
            lock.unlock()
        case ES_EVENT_TYPE_NOTIFY_TRUNCATE:
            changed(text(e.truncate.target.pointee.path), m)
        case ES_EVENT_TYPE_NOTIFY_RENAME:
            changed(Self.destination(e.rename), m)
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            changed(text(e.unlink.target.pointee.path), m)
        default: break
        }
        Self.allow(c, m)
    }

    /// The file a `create` made: named as there already, once it is.
    private static func made(_ c: es_event_create_t) -> String {
        c.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
            ? text(c.destination.existing_file.pointee.path)
            : text(c.destination.new_path.dir.pointee.path) + "/" + text(c.destination.new_path.filename)
    }

    private static func destination(_ r: es_event_rename_t) -> String {
        r.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
            ? text(r.destination.existing_file.pointee.path)
            : text(r.destination.new_path.dir.pointee.path) + "/" + text(r.destination.new_path.filename)
    }

    /// A watched folder holds files with other rules, or none (a credential
    /// in ~/.codex): only a file a rule holds is cloned.
    private func isHeld(_ path: String) -> Bool {
        if heldRule(path) != nil { return true }
        lock.lock()
        defer { lock.unlock() }
        return listedAs[path] != nil
    }

    /// Under the lock.
    private func clone(_ path: String) -> Before {
        clones += 1
        let to = "\(copies)/\(clones)"
        if clonefile(path, to, 0) == 0 { return .clone(to) }
        return errno == ENOENT ? .nothing : .unknown
    }

    /// Before the write: the file as it is, cloned, unless a clone from an
    /// earlier write is still held.
    private func hold(_ path: String) {
        guard isHeld(path) else { return }
        lock.lock()
        defer { lock.unlock() }
        if held[path] != nil {
            held[path]!.last = Date()
        } else {
            held[path] = (clone(path), Date())
        }
    }

    /// After a write: the lines that are in the file and were not, and the
    /// lines that were and are not. The clone is then of the file as it is
    /// now, for a writer that goes on.
    private func changed(_ path: String, _ m: UnsafePointer<es_message_t>) {
        lock.lock()
        guard let (before, _) = held[path] else { lock.unlock(); return }
        var was: [String]? = []
        switch before {
        case .clone(let copy):
            was = Self.lines(copy)
            unlink(copy)
        case .nothing: break
        case .unknown: was = nil
        }
        let now = Self.lines(path)
        held[path] = (clone(path), Date())
        let listed = listedAs[path] ?? path
        lock.unlock()

        // a file that is not text, or is large, has no lines to say
        guard let was, let now else { return }
        var left: [String: Int] = [:]
        for l in was { left[l, default: 0] += 1 }
        var added: [String] = []
        for l in now {
            if let n = left[l], n > 0 { left[l] = n - 1 } else { added.append(l) }
        }
        var gone: [String] = []
        for l in was {
            if let n = left[l], n > 0 { left[l] = n - 1; gone.append(l) }
        }
        if added.isEmpty && gone.isEmpty { return }

        let v = m.pointee.version
        let cut = max(0, added.count - Self.most) + max(0, gone.count - Self.most)
        let said = { (lines: [String]) in lines.prefix(Self.most).map { $0.count > Self.longest ? $0.prefix(Self.longest) + "…" : $0 } }
        let record: [String: Any] = [
            "time": stamp(m.pointee.time.tv_sec, m.pointee.time.tv_nsec),
            "mach_time": m.pointee.mach_time,
            "version": Int(v),
            "process": process(UnsafePointer(m.pointee.process), v),
            "event": ["edit": ["target": ["path": listed], "added": said(added), "removed": said(gone), "cut": cut]],
        ]
        guard var line = try? JSONSerialization.data(withJSONObject: record, options: [.withoutEscapingSlashes]) else { return }
        line.append(0x0A)
        // never from the handler: a reader that stalls would hold the write
        // this client is holding
        out.async { [onLine] in onLine(line) }
    }

    /// A text file's lines, the blank ones left out. Nil for a file that is
    /// large or is not text; none for a file that is not there.
    private static func lines(_ path: String) -> [String]? {
        var st = stat()
        guard stat(path, &st) == 0 else { return [] }
        guard st.st_size <= largest, let data = FileManager.default.contents(atPath: path),
            let text = String(data: data, encoding: .utf8)
        else { return nil }
        return text.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.allSatisfy(\.isWhitespace) }
    }

    private func sweep() {
        lock.lock()
        defer { lock.unlock() }
        let old = Date().addingTimeInterval(-Self.keep)
        for (path, h) in held where h.last < old {
            if case .clone(let copy) = h.before { unlink(copy) }
            held[path] = nil
        }
    }

    /// The folder of clones, there and empty, for root alone.
    static func emptyCopies() {
        let copies = dir + "/copies"
        try? FileManager.default.removeItem(atPath: copies)
        try? FileManager.default.createDirectory(atPath: copies, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        chmod(dir, 0o700)
    }
}
