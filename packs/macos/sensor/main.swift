// tangent-sensor: the macos pack's Endpoint Security client. It writes the
// events plugin macos reads, one JSON line each, to stdout:
//
//   sudo tangent-sensor | nc -U es.sock
//
// The lines are in the shape of eslogger's, Apple's own Endpoint Security
// tool, with its field names. A line holds what the plugin reads and leaves
// out the rest (the stat blocks, the code hashes), so it is about half the
// size of eslogger's. One field is not eslogger's: an exec of a shell or an
// interpreter has `hashes`, the script it was started on by what is in it
// (hash.swift). Nothing is filtered yet: every event of the ten kinds is
// written.
//
// It needs root, Full Disk Access for the terminal that starts it, and the
// com.apple.developer.endpoint-security.client entitlement, which Apple
// grants to a team and a provisioning profile carries (README.md).

import EndpointSecurity
import Foundation

// MARK: eslogger's values

func text(_ t: es_string_token_t) -> String {
    guard let data = t.data, t.length > 0 else { return "" }
    return String(decoding: UnsafeRawBufferPointer(start: data, count: t.length), as: UTF8.self)
}

/// eslogger's time: UTC, nine digits of a second.
func stamp(_ sec: Int, _ nsec: Int) -> String {
    var t = time_t(sec)
    var tm = tm()
    gmtime_r(&t, &tm)
    return String(
        format: "%04d-%02d-%02dT%02d:%02d:%02d.%09dZ",
        Int(tm.tm_year) + 1900, Int(tm.tm_mon) + 1, Int(tm.tm_mday),
        Int(tm.tm_hour), Int(tm.tm_min), Int(tm.tm_sec), nsec)
}

func token(_ a: audit_token_t) -> [String: Any] {
    [
        "asid": Int(audit_token_to_asid(a)),
        "auid": Int(audit_token_to_auid(a)),
        "egid": Int(audit_token_to_egid(a)),
        "euid": Int(audit_token_to_euid(a)),
        "pid": Int(audit_token_to_pid(a)),
        "pidversion": Int(audit_token_to_pidversion(a)),
        "rgid": Int(audit_token_to_rgid(a)),
        "ruid": Int(audit_token_to_ruid(a)),
    ]
}

/// A file: its path, without eslogger's `stat`.
func file(_ f: UnsafePointer<es_file_t>) -> [String: Any] {
    ["path": text(f.pointee.path), "path_truncated": f.pointee.path_truncated]
}

func file(_ f: UnsafeMutablePointer<es_file_t>?) -> Any {
    f.map { file(UnsafePointer($0)) } ?? NSNull()
}

func process(_ p: UnsafePointer<es_process_t>, _ version: UInt32) -> [String: Any] {
    let q = p.pointee
    var d: [String: Any] = [
        "audit_token": token(q.audit_token),
        "ppid": Int(q.ppid),
        "original_ppid": Int(q.original_ppid),
        "group_id": Int(q.group_id),
        "session_id": Int(q.session_id),
        "codesigning_flags": Int(q.codesigning_flags),
        "is_platform_binary": q.is_platform_binary,
        "is_es_client": q.is_es_client,
        "signing_id": text(q.signing_id),
        "team_id": q.team_id.length > 0 ? text(q.team_id) as Any : NSNull(),
        "executable": file(q.executable),
    ]
    if version >= 2 { d["tty"] = file(q.tty) }
    if version >= 3 {
        d["start_time"] = stamp(q.start_time.tv_sec, Int(q.start_time.tv_usec) * 1000)
    }
    if version >= 4 {
        d["responsible_audit_token"] = token(q.responsible_audit_token)
        d["parent_audit_token"] = token(q.parent_audit_token)
    }
    return d
}

func process(_ p: UnsafeMutablePointer<es_process_t>?, _ version: UInt32) -> Any {
    p.map { process(UnsafePointer($0), version) as Any } ?? NSNull()
}

/// Where a `create` or a `rename` wrote: a file that was there, or a new name
/// in a directory.
func destination(
    existing: Bool, file existingFile: UnsafeMutablePointer<es_file_t>?,
    dir: UnsafeMutablePointer<es_file_t>?, name: es_string_token_t
) -> [String: Any] {
    if existing {
        return ["existing_file": file(existingFile)]
    }
    return ["new_path": ["dir": file(dir), "filename": text(name)]]
}

// MARK: the twelve events

/// The scripts of this run, hashed once for each state of each (hash.swift).
let scriptHashes = ScriptHashes()

/// Each with eslogger's name for it. The last is the one a macOS this is built
/// for (13 and later) may not know: tcc_modify came with 15.4.
let subscribed: [(kind: es_event_type_t, name: String, since: String?)] = [
    (ES_EVENT_TYPE_NOTIFY_EXEC, "exec", nil), (ES_EVENT_TYPE_NOTIFY_FORK, "fork", nil),
    (ES_EVENT_TYPE_NOTIFY_EXIT, "exit", nil), (ES_EVENT_TYPE_NOTIFY_OPEN, "open", nil),
    (ES_EVENT_TYPE_NOTIFY_CLOSE, "close", nil), (ES_EVENT_TYPE_NOTIFY_CREATE, "create", nil),
    (ES_EVENT_TYPE_NOTIFY_RENAME, "rename", nil), (ES_EVENT_TYPE_NOTIFY_UNLINK, "unlink", nil),
    (ES_EVENT_TYPE_NOTIFY_LINK, "link", nil), (ES_EVENT_TYPE_NOTIFY_CLONE, "clone", nil),
    (ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD, "btm_launch_item_add", nil),
    (ES_EVENT_TYPE_NOTIFY_TCC_MODIFY, "tcc_modify", "15.4"),
]

/// The event under eslogger's name for it, and its body.
func event(_ m: UnsafePointer<es_message_t>) -> (String, [String: Any])? {
    let v = m.pointee.version
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_NOTIFY_EXEC:
        // in place: the arguments and the environment are read through the
        // event's own address
        let offset = MemoryLayout<es_message_t>.offset(of: \es_message_t.event)!
        let e = (UnsafeRawPointer(m) + offset).assumingMemoryBound(to: es_event_exec_t.self)
        let args = (0..<es_exec_arg_count(e)).map { text(es_exec_arg(e, $0)) }
        var body: [String: Any] = [
            "target": process(UnsafePointer(e.pointee.target), v),
            "args": args,
            "env": (0..<es_exec_env_count(e)).map { text(es_exec_env(e, $0)) },
        ]
        if v >= 2 { body["script"] = file(e.pointee.script) }
        if v >= 3 { body["cwd"] = file(UnsafePointer(e.pointee.cwd)) }
        if v >= 7 { body["dyld_exec_path"] = text(e.pointee.dyld_exec_path) }
        // not eslogger's: the script a shell or an interpreter was started
        // on, by what is in it (hash.swift)
        let hashes = scriptHashes.of(
            executable: text(e.pointee.target.pointee.executable.pointee.path), args: args,
            cwd: v >= 3 ? text(e.pointee.cwd.pointee.path) : nil,
            script: v >= 2 ? e.pointee.script.map { text($0.pointee.path) } : nil)
        if !hashes.isEmpty { body["hashes"] = hashes }
        return ("exec", body)
    case ES_EVENT_TYPE_NOTIFY_FORK:
        return ("fork", ["child": process(UnsafePointer(m.pointee.event.fork.child), v)])
    case ES_EVENT_TYPE_NOTIFY_EXIT:
        return ("exit", ["stat": Int(m.pointee.event.exit.stat)])
    case ES_EVENT_TYPE_NOTIFY_OPEN:
        let e = m.pointee.event.open
        return ("open", ["fflag": Int(e.fflag), "file": file(UnsafePointer(e.file))])
    case ES_EVENT_TYPE_NOTIFY_CLOSE:
        let e = m.pointee.event.close
        var body: [String: Any] = ["modified": e.modified, "target": file(UnsafePointer(e.target))]
        if v >= 6 { body["was_mapped_writable"] = e.was_mapped_writable }
        return ("close", body)
    case ES_EVENT_TYPE_NOTIFY_CREATE:
        let e = m.pointee.event.create
        let existing = e.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
        return (
            "create",
            [
                "destination_type": Int(e.destination_type.rawValue),
                "destination": existing
                    ? destination(existing: true, file: e.destination.existing_file, dir: nil, name: es_string_token_t())
                    : destination(
                        existing: false, file: nil, dir: e.destination.new_path.dir,
                        name: e.destination.new_path.filename),
            ]
        )
    case ES_EVENT_TYPE_NOTIFY_RENAME:
        let e = m.pointee.event.rename
        let existing = e.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE
        return (
            "rename",
            [
                "source": file(UnsafePointer(e.source)),
                "destination_type": Int(e.destination_type.rawValue),
                "destination": existing
                    ? destination(existing: true, file: e.destination.existing_file, dir: nil, name: es_string_token_t())
                    : destination(
                        existing: false, file: nil, dir: e.destination.new_path.dir,
                        name: e.destination.new_path.filename),
            ]
        )
    case ES_EVENT_TYPE_NOTIFY_UNLINK:
        let e = m.pointee.event.unlink
        return (
            "unlink",
            ["target": file(UnsafePointer(e.target)), "parent_dir": file(UnsafePointer(e.parent_dir))]
        )
    // a file under a second name, or copied without being read: neither is an
    // `open` of the file, and a `link` is no `create` of the name either
    case ES_EVENT_TYPE_NOTIFY_LINK:
        let e = m.pointee.event.link
        return (
            "link",
            [
                "source": file(UnsafePointer(e.source)), "target_dir": file(UnsafePointer(e.target_dir)),
                "target_filename": text(e.target_filename),
            ]
        )
    case ES_EVENT_TYPE_NOTIFY_CLONE:
        let e = m.pointee.event.clone
        return (
            "clone",
            [
                "source": file(UnsafePointer(e.source)), "target_dir": file(UnsafePointer(e.target_dir)),
                "target_name": text(e.target_name),
            ]
        )
    case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD:
        let e = m.pointee.event.btm_launch_item_add.pointee
        let item = e.item.pointee
        return (
            "btm_launch_item_add",
            [
                "instigator": process(e.instigator, v),
                "app": process(e.app, v),
                "executable_path": text(e.executable_path),
                "item": [
                    "item_type": Int(item.item_type.rawValue),
                    "legacy": item.legacy,
                    "managed": item.managed,
                    "uid": Int(item.uid),
                    "item_url": text(item.item_url),
                    "app_url": text(item.app_url),
                ],
            ]
        )
    case ES_EVENT_TYPE_NOTIFY_TCC_MODIFY:
        let e = m.pointee.event.tcc_modify.pointee
        return (
            "tcc_modify",
            [
                "service": text(e.service),
                "identity": text(e.identity),
                "identity_type": Int(e.identity_type.rawValue),
                "update_type": Int(e.update_type.rawValue),
                "instigator_token": token(e.instigator_token),
                "instigator": process(e.instigator, v),
                "responsible_token": e.responsible_token.map { token($0.pointee) as Any } ?? NSNull(),
                "responsible": process(e.responsible, v),
                "right": Int(e.right.rawValue),
                "reason": Int(e.reason.rawValue),
            ]
        )
    default:
        return nil
    }
}

// MARK: out

/// Writes `line` whole to `fd`. Returns false if the peer closed or errored.
func writeAll(_ line: Data, to fd: Int32) -> Bool {
    line.withUnsafeBytes { buf in
        guard let base = buf.baseAddress else { return true }
        var done = 0
        while done < buf.count {
            let n = Darwin.write(fd, base + done, buf.count - done)
            if n < 0 {
                if errno == EINTR { continue }
                return false
            }
            done += n
        }
        return true
    }
}

let stdoutLock = NSLock()

/// One line to stdout, whole. When the reader has gone the capture is over.
func write(line: Data) {
    // two clients write lines, each from its own thread
    stdoutLock.lock()
    defer { stdoutLock.unlock() }
    if !writeAll(line, to: STDOUT_FILENO) {
        exit(errno == EPIPE ? 0 : 1)
    }
}

func warn(_ what: String) {
    FileHandle.standardError.write(Data("tangent-sensor: \(what)\n".utf8))
}

// MARK: what the kernel dropped

// Each line is written from the handler, so a reader that stalls (a full
// pipe) holds the handler, and when the client's queue in the kernel is full
// the kernel drops events. It numbers the ones of each type as it queues
// them, so a gap in a type's numbers is what was dropped. The handler is
// called for one message at a time, and these are only touched from it.
final class DropTracker {
    var last: [UInt32: UInt64] = [:]  // by event type, the last seq_num seen
    var dropped: [String: UInt64] = [:]  // by event name, not yet reported
    var reported = 0  // the second of the last report

    /// Counts what went missing before this message, and says so on stderr, at
    /// most once a second.
    func account(_ m: UnsafePointer<es_message_t>, _ kind: String) {
        let type = m.pointee.event_type.rawValue
        let seq = m.pointee.seq_num
        if let before = last[type], seq > before + 1 {
            dropped[kind, default: 0] += seq - before - 1
        }
        last[type] = seq
        let now = m.pointee.time.tv_sec
        guard !dropped.isEmpty, now > reported else { return }
        let each = dropped.sorted { $0.key < $1.key }.map { "\($0.value) \($0.key)" }.joined(separator: ", ")
        warn("the kernel dropped events the reader was too slow to take, and they are not in the capture: \(each)")
        dropped = [:]
        reported = now
    }
}

func encodeEvent(_ m: UnsafePointer<es_message_t>, tracker: DropTracker) -> Data? {
    guard let (kind, body) = event(m) else { return nil }
    let v = m.pointee.version
    if v >= 2 { tracker.account(m, kind) }
    var record: [String: Any] = [
        "time": stamp(m.pointee.time.tv_sec, m.pointee.time.tv_nsec),
        "mach_time": m.pointee.mach_time,
        "version": Int(v),
        "event_type": Int(m.pointee.event_type.rawValue),
        "process": process(UnsafePointer(m.pointee.process), v),
        "event": [kind: body],
    ]
    if v >= 2 { record["seq_num"] = m.pointee.seq_num }
    if v >= 4 { record["global_seq_num"] = m.pointee.global_seq_num }
    guard var line = try? JSONSerialization.data(withJSONObject: record, options: [.withoutEscapingSlashes])
    else { return nil }
    line.append(0x0A)
    return line
}

struct ESStartError: Error {
    let code: String
    let message: String
}

/// Opens an Endpoint Security client and subscribes to every event Tangent
/// reads, calling `onLine` for each serialized NDJSON line.
func openESClient(forApp: Bool, onLine: @escaping (Data) -> Void) -> Result<Sensor, ESStartError> {
    let tracker = DropTracker()
    var client: OpaquePointer?
    // what was written to a listed file, as lines of the same capture (edits.swift)
    var edits: EditWatch?
    let made = es_new_client(&client) { _, m in
        edits?.saw(m)
        if let line = encodeEvent(m, tracker: tracker) {
            onLine(line)
        }
    }
    switch made {
    case ES_NEW_CLIENT_RESULT_SUCCESS: break
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:
        return .failure(ESStartError(code: "not_privileged", message: "not root: run it with sudo"))
    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:
        return .failure(ESStartError(
            code: "not_entitled",
            message: "not entitled: the binary is not signed with the Endpoint Security entitlement and a profile that grants it"
        ))
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:
        let grant = forApp
            ? "not permitted: grant Tangent Full Disk Access (System Settings -> Privacy & Security -> Full Disk Access)"
            : "not permitted: give the terminal Full Disk Access (System Settings, Privacy & Security) and restart it"
        return .failure(ESStartError(code: "not_permitted", message: grant))
    case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:
        return .failure(ESStartError(code: "too_many_clients", message: "too many Endpoint Security clients are running"))
    default:
        return .failure(ESStartError(code: "es_failed", message: "es_new_client failed (\(made.rawValue))"))
    }
    guard let client else {
        return .failure(ESStartError(code: "es_failed", message: "es_new_client gave no client"))
    }
    // one at a time, so a refusal names its event. Only an event newer than the
    // oldest macOS this runs on may be refused, and only by a macOS older than
    // the event: without exec or fork there is no process tree, and a capture
    // that looks whole and is not is worse than none.
    for (kind, name, since) in subscribed {
        if es_subscribe(client, [kind], 1) == ES_RETURN_SUCCESS { continue }
        guard let since, !ProcessInfo.processInfo.isOperatingSystemAtLeast(version(since)) else {
            es_delete_client(client)
            return .failure(ESStartError(code: "subscribe_failed", message: "es_subscribe refused \(name)"))
        }
        warn("\(name) came with macOS \(since), and this is \(ProcessInfo.processInfo.operatingSystemVersionString): going on without it")
    }
    // the walk of every home that edits.swift starts is the sensor's own
    // reading, a line for every folder, and no part of the capture
    var me = ownToken()
    es_mute_process(client, &me)
    edits = EditWatch(onLine: onLine)
    return .success(Sensor(client: client, edits: edits))
}

/// The clients of a capture, closed from the thread that opened them.
struct Sensor {
    let client: OpaquePointer
    let edits: EditWatch?

    func close() {
        es_unsubscribe_all(client)
        es_delete_client(client)
        edits?.close()
    }
}

// MARK: main

func fail(_ why: String) -> Never {
    warn(why)
    exit(1)
}

func version(_ dotted: String) -> OperatingSystemVersion {
    let n = dotted.split(separator: ".").map { Int($0) ?? 0 } + [0, 0, 0]
    return OperatingSystemVersion(majorVersion: n[0], minorVersion: n[1], patchVersion: n[2])
}

// Modes other than the foreground stdout sensor.
switch CommandLine.arguments.dropFirst().first {
case "notify": notify()
case "daemon": runDaemon()
case "menubar": runMenuBar()
case "key": runKeyCommand()
case "service": runService()
case "freezes": runFreezes()
default: break
}
if openedByMacOS() { opened() }

signal(SIGPIPE, SIG_IGN)  // a closed pipe is an error from write, handled there

switch openESClient(forApp: false, onLine: { write(line: $0) }) {
case .success(let sensor):
    // stopped, it leaves no clone of a user's file behind (edits.swift)
    var stops: [DispatchSourceSignal] = []
    if sensor.edits != nil {
        for sig in [SIGTERM, SIGINT] {
            signal(sig, SIG_IGN)
            let stop = DispatchSource.makeSignalSource(signal: sig, queue: .main)
            stop.setEventHandler { EditWatch.emptyCopies(); exit(0) }
            stop.resume()
            stops.append(stop)
        }
    }
    dispatchMain()
case .failure(let err):
    fail(err.message)
}
