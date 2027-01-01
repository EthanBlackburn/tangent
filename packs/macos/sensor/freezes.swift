// freezes.swift: what the sensor would freeze, said and not done.
//
//   sudo tangent-sensor freezes                          this Mac, as it goes
//   sudo tangent-sensor freezes --hold 5                 and freezes each for 5 s
//   tangent-sensor freezes --replay es.ndjson net.ndjson  a recording
//
// A program can be stopped before it uses a secret it has opened, or sends
// anything on a connection it has just made. Which programs to stop is the
// question, and this is a rule for it: it writes a line for each program it
// would have stopped, so that how often that is can be counted on a Mac in
// use. With `--hold` it does stop each, for as long as deciding about it might
// take, and then always lets it go on: whether work goes on too is the test.
//
// The rule is about where code came from. Code that was here before this
// started is familiar, and so is what Apple or a known developer signed.
// The rest is what arrived since:
//
//   outside  a package, a download, a clone, an extension, or what one of
//            those wrote: stopped when it opens a secret, sets itself to run
//            at login, or connects to a host it has not been seen with
//   here     written on this Mac, by a person or their agent: stopped for
//            the first two, and not when a tool it runs reads that tool's
//            own login (`gh`, `ssh`, `aws`)
//
// A tool is judged by the code it runs, `node` by its script and the modules
// it loads, and what a program starts is judged as the program is. The same
// code, doing the same to the same thing, is one line and not many.
//
// A line has paths, host names and pids. It has no command line, no
// environment and nothing of what is in a file.

import Darwin
import EndpointSecurity
import Foundation

enum Origin: String { case outside, here }

/// Code that arrived since the start: the file, where it came from, what
/// brought it, and which writing of the file it is.
struct Arrived {
    let path: String, from: Origin, by: String, serial: Int

    /// One package is one thing to decide on, however many files it has.
    var id: String {
        for folder in ["/node_modules/", "/site-packages/", "/extensions/"] {
            guard let at = path.range(of: folder, options: .backwards) else { continue }
            let rest = path[at.upperBound...].split(separator: "/")
            let names = rest.first?.hasPrefix("@") == true ? 2 : 1
            return String(path[..<at.upperBound]) + rest.prefix(names).joined(separator: "/")
        }
        return "\(path)#\(serial)"
    }
}

final class FreezeRule {
    private struct Program {
        var path = "", parent: Int32 = 0, code: Arrived?
        /// What this program brings in from elsewhere (`npm`), if it does.
        var brings: String?
        /// The outside file it has read, for a tool that copies or unpacks.
        var read: Arrived?
        var interpreter = false
        /// The Developer ID team that signed it, as the kernel has it.
        var team = ""
    }

    private var programs: [Int32: Program] = [:]
    /// What was written since the start, by the path it is at. A folder moved
    /// into place stands for all that is in it.
    private var made: [String: Arrived] = [:]
    private var moved = Set<String>()
    private var said = Set<String>()
    private var serial = 0
    /// `curl … | sh`: the downloads still running, and the interpreters that
    /// read their code from a pipe, by the shell that started both.
    private var fetching: [Int32: Set<Int32>] = [:]
    private var piped: [Int32: Int32] = [:]
    private let lock = NSLock()
    private let onLine: ([String: Any]) -> Void

    init(onLine: @escaping ([String: Any]) -> Void) { self.onLine = onLine }

    // MARK: names

    private static func base(_ path: String) -> String { String(path[(path.lastIndex(of: "/").map(path.index(after:)) ?? path.startIndex)...]) }

    private static let packageTools: Set<String> = [
        "npm", "npx", "pnpm", "yarn", "pip", "pip3", "uv", "uvx", "pipx", "poetry", "corepack", "cargo", "rustup", "rustup-init", "go", "gem", "bundle", "brew", "conda",
    ]
    private static let shells: Set<String> = ["sh", "bash", "zsh", "dash", "ksh"]
    private static let downloads: Set<String> = ["curl", "wget", "aria2c"]
    private static let copies: Set<String> = ["cp", "cat", "tar", "bsdtar", "unzip", "ditto", "gunzip", "gzip", "xz", "zstd", "rsync", "install", "tee", "dd", "sed", "base64", "openssl", "hdiutil"]
    private static let browsers = ["Google Chrome", "Safari", "firefox", "Arc", "Brave Browser", "Microsoft Edge", "Chromium", "com.apple.WebKit.Networking", "Code Helper", "Cursor Helper", "Slack", "sharingd", "installd"]
    private static let codeFiles: Set<String> = ["py", "pyc", "pth", "js", "cjs", "mjs", "ts", "tsx", "jsx", "sh", "bash", "zsh", "rb", "node", "so", "dylib", "pl", "scpt", "applescript", "jar"]
    /// Files that run code when Python loads them.
    private static let pickles: Set<String> = ["pkl", "pickle", "pt", "bin", "joblib", "ckpt"]

    private static func interprets(_ path: String) -> Bool {
        let b = base(path)
        return runsScripts(path) || b == "java" || b.hasPrefix("Code Helper") || b.hasPrefix("Cursor Helper") || b == "Electron"
    }

    /// The tool that brings code in, if this start is of one.
    private static func brings(_ path: String, _ args: [String]) -> String? {
        let b = base(path)
        if packageTools.contains(b) || downloads.contains(b) { return b }
        if b == "git" || b == "git-remote-https" {
            // a switch of branch writes files too, and they are this Mac's own
            return args.contains { ["clone", "pull", "submodule"].contains($0) } ? "git" : nil
        }
        if browsers.contains(where: { b.hasPrefix($0) }) { return b }
        guard interprets(path) else { return nil }
        for (i, arg) in args.enumerated().dropFirst().prefix(4) {
            if arg == "-m", i + 1 < args.count, packageTools.contains(args[i + 1]) { return args[i + 1] }
            if arg.hasPrefix("-") { continue }
            let name = base(arg).replacingOccurrences(of: "-cli", with: "").replacingOccurrences(of: ".cjs", with: "").replacingOccurrences(of: ".js", with: "").replacingOccurrences(of: ".rb", with: "")
            return packageTools.contains(name) ? name : nil
        }
        return nil
    }

    /// A tool reading the login that is its own.
    private static func ownLogin(_ program: String, _ path: String) -> Bool {
        let b = base(program)
        let own: [(String, String)] = [
            ("ssh", "/.ssh/"), ("scp", "/.ssh/"), ("sftp", "/.ssh/"), ("git", "/.git-credentials"), ("gh", "/.config/gh/"), ("aws", "/.aws/"), ("docker", "/.docker/"),
            ("kubectl", "/.kube/"), ("gcloud", "/gcloud/"), ("gpg", "/.gnupg/"), ("cargo", "/.cargo/"), ("codex", "/.codex/"), ("terraform", "/.terraform.d/"), ("security", "/Library/Keychains/"),
        ]
        return own.contains { b.hasPrefix($0.0) && path.contains($0.1) }
    }

    /// What a watched path is, in paths.txt's words. The first rule it matches
    /// is its rule, as in the plugin.
    private static func group(_ path: String) -> PathRule? {
        var p = Substring(path)
        if p.hasPrefix("/Users/"), let slash = p.dropFirst(7).firstIndex(of: "/") { p = "~" + p[slash...] }
        return allRules.first { r in
            p.hasPrefix(r.prefix) && p.hasSuffix(r.suffix) && (r.within.isEmpty || p.dropFirst(r.prefix.count).contains(r.within))
        }
    }

    private static func secret(_ path: String) -> Bool {
        if path.hasSuffix(".pub") || path.hasSuffix("/known_hosts") || path.hasSuffix("/.ssh/config") || path.hasSuffix("/.npmrc") { return false }
        for sample in [".env.example", ".env.sample", ".env.template", "/node_modules/", "/site-packages/"] where path.contains(sample) { return false }
        return group(path)?.group == "credentials"
    }

    private static let starts = ["/.zshrc", "/.zshenv", "/.zprofile", "/.zlogin", "/.bashrc", "/.bash_profile", "/.profile"]
    private static func login(_ path: String) -> Bool {
        if path.contains("/Library/LaunchAgents/") || path.contains("/Library/LaunchDaemons/") { return true }
        guard path.hasPrefix("/Users/"), let s = starts.first(where: { path.hasSuffix($0) }) else { return false }
        return !path.dropFirst(7).dropLast(s.count).contains("/")
    }

    private static let registries = ["npmjs.org", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "rust-lang.org", "golang.org", "rubygems.org", "ghcr.io", "brew.sh"]
    private static func registry(_ host: String) -> Bool { registries.contains { host == $0 || host.hasSuffix("." + $0) } }

    /// What an app itself connects to, by the team that signed it. Everything
    /// an editor's extensions do is done by the editor's own helper, so its
    /// telemetry is otherwise the extension's that was loaded last. Each host
    /// is a whole name, and one of the vendor's own: never a place for files, a
    /// gallery or an API a stranger has an account on, where what is sent
    /// could be read by them.
    private static let services: [(team: String, program: String, hosts: Set<String>)] = [
        ("UBF8T346G9", "Code Helper", ["default.exp-tas.com", "mobile.events.data.microsoft.com", "exp.individual.githubcopilot.com"]),
    ]
    private static func ownService(_ p: Program, _ host: String) -> Bool {
        services.contains { $0.team == p.team && base(p.path).hasPrefix($0.program) && $0.hosts.contains(host) }
    }

    // MARK: where code came from

    private func arrived(_ path: String) -> Arrived? {
        if let a = made[path] { return a }
        // compiled when it was installed: its source says where it is from
        if path.hasSuffix(".pyc"), let cache = path.range(of: "/__pycache__/"), let dot = path[cache.upperBound...].firstIndex(of: ".") {
            return arrived(path[..<cache.lowerBound] + "/" + path[cache.upperBound..<dot] + ".py")
        }
        var dir = Substring(path)
        while !moved.isEmpty, let slash = dir.lastIndex(of: "/"), slash > dir.startIndex {
            dir = dir[..<slash]
            if moved.contains(String(dir)), let a = made[String(dir)] { return Arrived(path: path, from: a.from, by: a.by, serial: a.serial) }
        }
        return nil
    }

    /// Outside code is what a program is judged by, over code written here.
    /// `started` is for what it was started as, its own file or its script:
    /// `npm` is only a name, and a download may have it too.
    private func runs(_ pid: Int32, _ code: Arrived?, started: Bool = false) {
        guard let code, var p = programs[pid] else { return }
        // npm reading a package it unpacks does not run it; an editor's helper runs the extensions it brings in
        if !started, let b = p.brings, Self.packageTools.contains(b) || b == "git" { return }
        if p.code == nil || (p.code?.from == .here && code.from == .outside) {
            p.code = code
            programs[pid] = p
        }
    }

    private func program(_ pid: Int32, _ path: String) -> Program {
        if let p = programs[pid], p.path == path { return p }
        // running before the start: familiar
        var p = programs[pid] ?? Program()
        p.path = path
        p.interpreter = Self.interprets(path)
        p.brings = p.brings ?? Self.brings(path, [])
        programs[pid] = p
        return p
    }

    // MARK: what happens

    func fork(_ parent: Int32, _ path: String, child: Int32) {
        lock.lock(); defer { lock.unlock() }
        var p = program(parent, path)
        p.parent = parent
        p.read = nil
        programs[child] = p
    }

    func exit(_ pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        guard let p = programs[pid] else { return }
        fetching[p.parent]?.remove(pid)
        // its line stays: a connection is heard of a moment after it is made
        if programs.count > 60_000 { programs[pid] = nil }
    }

    func exec(_ pid: Int32, parent: Int32, path: String, args: [String], script: String?, cwd: String?, signed: Bool, team: String) {
        lock.lock(); defer { lock.unlock() }
        var p = programs[pid] ?? Program()
        p.path = path
        p.parent = parent
        p.interpreter = Self.interprets(path)
        p.brings = Self.brings(path, args)
        p.read = nil
        p.team = team
        programs[pid] = p
        if !signed { runs(pid, arrived(path), started: true) }
        if let script { runs(pid, arrived(script), started: true) }
        if let p = p.brings, Self.downloads.contains(p) {
            fetching[parent, default: []].insert(pid)
            if let reader = piped[parent] { runs(reader, Arrived(path: "code piped from \(p)", from: .outside, by: p, serial: 0)) }
        }
        guard p.interpreter, args.first?.hasPrefix("-") != true else { return }
        // `sh -s -- -y minimal`: the script is on its input, and the words are the script's own
        let fromInput = Self.shells.contains(Self.base(path)) && args.dropFirst().prefix { $0.hasPrefix("-") && $0 != "--" }.contains { !$0.hasPrefix("--") && $0.contains("s") }
        let named = fromInput ? nil : args.dropFirst().first { !$0.hasPrefix("-") }
        if p.brings != nil {
            // `node …/npm-cli.js`: the tool is that file, wherever it is from
            if let named, named.utf8.count <= scriptPathBytes, let file = scriptPath(named, cwd: cwd) { runs(pid, arrived(file), started: true) }
            return
        }
        if args.dropFirst().contains(where: { ["-c", "-e", "-p", "--eval", "-m"].contains($0) }) || args.dropFirst().first?.hasPrefix("-") == true && args[1].hasSuffix("c") { return }
        if let named {
            if named.utf8.count <= scriptPathBytes, let file = scriptPath(named, cwd: cwd) { runs(pid, arrived(file)) }
        } else if let download = fetching[parent]?.first, let from = programs[download]?.brings {
            runs(pid, Arrived(path: "code piped from \(from)", from: .outside, by: from, serial: 0))
        } else {
            piped[parent] = pid
        }
    }

    func open(_ pid: Int32, _ program: String, _ path: String, time: String) {
        lock.lock(); defer { lock.unlock() }
        let p = self.program(pid, program)
        let ext = path.lastIndex(of: ".").map { String(path[path.index(after: $0)...]) } ?? ""
        if p.interpreter, !path.contains("/.claude/shell-snapshots/"),
            Self.codeFiles.contains(ext) || (Self.pickles.contains(ext) && Self.base(program).lowercased().hasPrefix("python"))
        {
            runs(pid, arrived(path))
        } else if p.read == nil, Self.copies.contains(Self.base(program)), let a = arrived(path), a.from == .outside {
            programs[pid]?.read = a
        }
        if Self.secret(path) { moment(pid, "secret", path, time) }
    }

    /// A file made, or written: `source` when it is another file moved,
    /// linked or cloned, and then it is from where that one is.
    func wrote(_ pid: Int32, _ program: String, _ path: String, source: String? = nil, folder: Bool = false, time: String) {
        lock.lock(); defer { lock.unlock() }
        let p = self.program(pid, program)
        // macOS updating itself: what it brings is Apple's. (An installer package a person opens is `installd`'s.)
        if Self.base(program) == "system_installd" { return }
        serial += 1
        let known = source.flatMap(arrived)
        // an editor unpacks an extension itself, and did not write it
        let extensionOf = ["/.vscode/extensions/", "/.cursor/extensions/", "/.windsurf/extensions/"].contains { path.contains($0) }
        let outside = extensionOf || known?.from == .outside || p.code?.from == .outside || p.brings != nil || p.read != nil
        let by = known?.by ?? p.brings ?? p.read?.by ?? p.code?.by ?? Self.base(program)
        // what was here before and is only moved is as familiar as it was
        if source == nil || known != nil || outside {
            if made.count > 1_500_000 { made.removeAll(); moved.removeAll() }
            made[path] = Arrived(path: path, from: outside ? .outside : .here, by: by, serial: known?.serial ?? serial)
            if folder { moved.insert(path) }
        }
        if let source, Self.secret(source) { moment(pid, "secret", source, time) }
        if Self.login(path) { moment(pid, "login", path, time) }
    }

    func connected(_ pid: Int32, host: String, time: String) {
        lock.lock(); defer { lock.unlock() }
        if host.hasPrefix("127.") || host == "::1" || host == "localhost" || host.hasPrefix("fe80") || Self.registry(host) { return }
        moment(pid, "connect", host, time)
    }

    private func moment(_ pid: Int32, _ why: String, _ what: String, _ time: String) {
        guard let p = programs[pid], let code = p.code else { return }
        if code.from == .here && why == "connect" { return }
        if why == "connect" && Self.ownService(p, what) { return }
        let own = code.from == .here && why == "secret" && Self.ownLogin(p.path, what)
        // a folder of secrets is one thing to be let into
        let thing = why == "secret" ? Self.group(what).map { $0.prefix + $0.within + $0.suffix } ?? what : what
        guard said.insert("\(code.id)|\(why)|\(thing)|\(own)").inserted else { return }
        onLine([
            "time": time, "freeze": !own, "why": why, "what": what, "program": p.path, "pid": Int(pid),
            "code": code.path, "from": code.from.rawValue, "by": code.by,
        ])
    }
}

// MARK: holding

// The kernel's own suspend of a process, which is not a signal: the shell that
// started it is not told, so a command in a terminal is not put aside as a
// stopped job, and nobody's SIGCONT wakes it.
@_silgen_name("pid_suspend") private func pid_suspend(_ pid: Int32) -> Int32
@_silgen_name("pid_resume") private func pid_resume(_ pid: Int32) -> Int32

/// Holds programs for a while, and lets every one go again: after its time,
/// when this ends, and, from a process of its own, when this is killed.
private final class Holds {
    let seconds: Int
    private var held = Set<Int32>()
    private let lock = NSLock()
    private let spare: Int32

    /// Starts `freezes --release SECONDS` in a session of its own. It is told
    /// of each program before it is held, down a pipe that closes when this
    /// process is gone, however it went.
    init(seconds: Int) {
        self.seconds = seconds
        var ends: [Int32] = [0, 0]
        guard pipe(&ends) == 0 else { fail("no pipe") }
        _ = fcntl(ends[1], F_SETFD, FD_CLOEXEC)
        var attributes: posix_spawnattr_t?, actions: posix_spawn_file_actions_t?
        posix_spawnattr_init(&attributes)
        posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETSID | POSIX_SPAWN_CLOEXEC_DEFAULT))
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_adddup2(&actions, ends[0], 0)
        let words = ["tangent-sensor", "freezes", "--release", "\(seconds + 1)"]
        var argv: [UnsafeMutablePointer<CChar>?] = words.map { strdup($0) } + [nil]
        var child: pid_t = 0
        guard let me = Bundle.main.executablePath, posix_spawn(&child, me, &actions, &attributes, &argv, environ) == 0 else {
            fail("nothing to let programs go again if this is killed: holding none")
        }
        close(ends[0])
        spare = ends[1]
    }

    /// Whether it is held now. One that has already ended is not.
    func hold(_ pid: Int32) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard pid > 1, pid != getpid(), !held.contains(pid) else { return false }
        var told = pid
        guard Darwin.write(spare, &told, 4) == 4, pid_suspend(pid) == 0 else { return false }
        held.insert(pid)
        DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(seconds)) { [self] in release(pid) }
        return true
    }

    private func release(_ pid: Int32) {
        lock.lock(); defer { lock.unlock() }
        if held.remove(pid) != nil { _ = pid_resume(pid) }
    }

    func releaseAll() {
        lock.lock(); defer { lock.unlock() }
        for pid in held { _ = pid_resume(pid) }
        held.removeAll()
    }

    /// The other process. Resuming one that is not held does nothing.
    static func spareProcess(after seconds: Int) -> Never {
        for sig in [SIGTERM, SIGINT, SIGHUP] { signal(sig, SIG_IGN) }
        let lock = NSLock()
        var told: [Int32: Int] = [:]
        while true {
            var pid: Int32 = 0
            guard read(0, &pid, 4) == 4 else { break }
            lock.lock(); told[pid, default: 0] += 1; lock.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + .seconds(seconds)) { [pid] in
                lock.lock(); defer { lock.unlock() }
                told[pid, default: 1] -= 1
                if told[pid] == 0 { told[pid] = nil; _ = pid_resume(pid) }
            }
        }
        lock.lock()
        for pid in told.keys { _ = pid_resume(pid) }
        Darwin.exit(0)
    }
}

// MARK: this Mac

/// Connections as they start, from tcpdump: who made each, and the name DNS
/// last gave the address. `--immediate-mode`, without which a packet is
/// handed over up to a second late.
private func watchConnections(_ rule: FreezeRule) {
    let dump = Process(), pipe = Pipe()
    dump.executableURL = URL(fileURLWithPath: "/usr/sbin/tcpdump")
    dump.arguments = [
        "-i", "pktap,all", "-k", "NP", "-n", "-l", "-tt", "-vv", "--immediate-mode",
        "(tcp[tcpflags] & tcp-syn != 0 and tcp[tcpflags] & tcp-ack == 0) or (ip6 and ip6[6] = 6 and ip6[53] & 0x12 = 0x02) or (udp dst port 443 and udp[8] & 0xf0 = 0xc0) or udp src port 53",
    ]
    dump.standardOutput = pipe
    dump.standardError = FileHandle.nullDevice
    do { try dump.run() } catch { fail("tcpdump did not start: \(error)") }
    var names = DumpReader(rule: rule)
    Thread.detachNewThread {
        var rest = Data()
        while true {
            let more = pipe.fileHandleForReading.availableData
            if more.isEmpty { fail("tcpdump ended") }
            rest.append(more)
            while let end = rest.firstIndex(of: 0x0A) {
                names.line(String(decoding: rest[rest.startIndex..<end], as: UTF8.self))
                rest.removeSubrange(rest.startIndex...end)
            }
        }
    }
}

/// tcpdump's text. A packet is one or more lines: the first has the time and
/// the process, and any of them the two addresses.
struct DumpReader {
    let rule: FreezeRule
    private var pid: Int32 = 0, at = 0.0
    private var names: [String: String] = [:]

    init(rule: FreezeRule) { self.rule = rule }

    mutating func line(_ line: String) {
        if line.first?.isNumber == true { pid = 0 }
        if line.first?.isNumber == true, let open = line.range(of: " ("), let time = Double(line[..<open.lowerBound]) {
            at = time
            // the last pid is of the process the connection is for
            let tags = line[open.upperBound...].prefix(while: { $0 != ")" })
            pid = tags.split(separator: ",").compactMap { t in t.contains("proc ") ? t.split(separator: ":").last.flatMap { Int32($0) } : nil }.last ?? 0
        }
        // `… example.com. [1m] A 93.184.216.34`, or through a CNAME
        if line.contains(" A ") || line.contains(" AAAA ") {
            let words = line.split(whereSeparator: { $0 == " " || $0 == "," }).map(String.init)
            var asked: String?
            for (i, w) in words.enumerated() {
                if asked == nil, w.hasSuffix("?"), i + 1 < words.count { asked = String(words[i + 1].drop(while: { $0 == "." })) }
                if w == "A" || w == "AAAA", i + 1 < words.count, let asked { remember(words[i + 1], asked) }
            }
            return
        }
        guard let arrow = line.range(of: " > "), line.contains("Flags [S") || line.contains(".443: ") else { return }
        var to = String(line[arrow.upperBound...].prefix(while: { $0 != " " }))
        if to.hasSuffix(":") { to.removeLast() }
        guard let port = to.lastIndex(of: "."), pid > 0 else { return }
        let address = String(to[..<port])
        let time = stamp(Int(at), Int((at - at.rounded(.down)) * 1e9))
        rule.connected(pid, host: names[address] ?? address, time: time)
    }

    private mutating func remember(_ address: String, _ name: String) {
        if names.count > 50_000 { names.removeAll() }
        names[address] = name.hasSuffix(".") ? String(name.dropLast()) : name
    }
}

private func feed(_ rule: FreezeRule, _ m: UnsafePointer<es_message_t>) {
    let actor = m.pointee.process.pointee
    let pid = audit_token_to_pid(actor.audit_token), path = text(actor.executable.pointee.path)
    let time = stamp(m.pointee.time.tv_sec, m.pointee.time.tv_nsec)
    let isFolder = { (f: UnsafeMutablePointer<es_file_t>) in f.pointee.stat.st_mode & S_IFMT == S_IFDIR }
    switch m.pointee.event_type {
    case ES_EVENT_TYPE_NOTIFY_FORK:
        rule.fork(pid, path, child: audit_token_to_pid(m.pointee.event.fork.child.pointee.audit_token))
    case ES_EVENT_TYPE_NOTIFY_EXIT:
        rule.exit(pid)
    case ES_EVENT_TYPE_NOTIFY_EXEC:
        let offset = MemoryLayout<es_message_t>.offset(of: \es_message_t.event)!
        let e = (UnsafeRawPointer(m) + offset).assumingMemoryBound(to: es_event_exec_t.self)
        let t = e.pointee.target.pointee
        rule.exec(
            audit_token_to_pid(t.audit_token), parent: t.ppid, path: text(t.executable.pointee.path),
            args: (0..<min(es_exec_arg_count(e), 8)).map { text(es_exec_arg(e, $0)) },
            script: e.pointee.script.map { text($0.pointee.path) }, cwd: text(e.pointee.cwd.pointee.path),
            signed: t.is_platform_binary || t.team_id.length > 0, team: text(t.team_id))
    case ES_EVENT_TYPE_NOTIFY_OPEN:
        let e = m.pointee.event.open
        let file = text(e.file.pointee.path)
        if e.fflag & FWRITE != 0 {
            if FreezeRuleWrites.matter(file) { rule.wrote(pid, path, file, time: time) }
        } else if !isFolder(e.file) {
            rule.open(pid, path, file, time: time)
        }
    case ES_EVENT_TYPE_NOTIFY_CREATE:
        let e = m.pointee.event.create
        let new = e.destination_type == ES_DESTINATION_TYPE_NEW_PATH
        rule.wrote(
            pid, path, new ? text(e.destination.new_path.dir.pointee.path) + "/" + text(e.destination.new_path.filename) : text(e.destination.existing_file.pointee.path),
            time: time)
    case ES_EVENT_TYPE_NOTIFY_RENAME:
        let e = m.pointee.event.rename
        let new = e.destination_type == ES_DESTINATION_TYPE_NEW_PATH
        rule.wrote(
            pid, path, new ? text(e.destination.new_path.dir.pointee.path) + "/" + text(e.destination.new_path.filename) : text(e.destination.existing_file.pointee.path),
            source: text(e.source.pointee.path), folder: isFolder(e.source), time: time)
    case ES_EVENT_TYPE_NOTIFY_LINK:
        let e = m.pointee.event.link
        rule.wrote(pid, path, text(e.target_dir.pointee.path) + "/" + text(e.target_filename), source: text(e.source.pointee.path), time: time)
    case ES_EVENT_TYPE_NOTIFY_CLONE:
        let e = m.pointee.event.clone
        rule.wrote(pid, path, text(e.target_dir.pointee.path) + "/" + text(e.target_name), source: text(e.source.pointee.path), folder: isFolder(e.source), time: time)
    default: break
    }
}

/// A file opened to be written that was there already: its code is new only
/// if it is code, and most writes are to databases and logs.
enum FreezeRuleWrites {
    static func matter(_ path: String) -> Bool {
        for end in [".sh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".plist", "rc", "profile", ".zshenv"] where path.hasSuffix(end) { return true }
        return false
    }
}

// MARK: a recording

private func replay(_ rule: FreezeRule, es: String, net: String) {
    var connections: [(String, Int32, String)] = []
    func lines(_ path: String, _ each: ([String: Any]) -> Void) {
        guard let f = fopen(path, "r") else { fail("no \(path)") }
        defer { fclose(f) }
        var buffer: UnsafeMutablePointer<CChar>?, size = 0
        defer { free(buffer) }
        while true {
            let n = getline(&buffer, &size, f)
            if n <= 0 { return }
            autoreleasepool {
                if let o = try? JSONSerialization.jsonObject(with: Data(bytes: buffer!, count: n)) as? [String: Any] { each(o) }
            }
        }
    }
    lines(net) { o in
        guard let c = o["net"] as? [String: Any], let time = o["time"] as? String else { return }
        let pid = (c["epid"] ?? c["pid"]) as? Int ?? 0
        connections.append((String(time.prefix(26)), Int32(pid), (c["host"] ?? c["dst"]) as? String ?? ""))
    }
    connections.sort { $0.0 < $1.0 }
    var next = 0
    func path(_ f: Any?) -> String { (f as? [String: Any])?["path"] as? String ?? "" }
    func to(_ e: [String: Any]) -> String {
        let d = e["destination"] as? [String: Any] ?? [:]
        if let n = d["new_path"] as? [String: Any] { return path(n["dir"]) + "/" + (n["filename"] as? String ?? "") }
        return path(d["existing_file"])
    }
    func pid(_ p: [String: Any]) -> Int32 { Int32((p["audit_token"] as? [String: Any])?["pid"] as? Int ?? 0) }
    lines(es) { o in
        guard let (kind, body) = (o["event"] as? [String: Any])?.first, let e = body as? [String: Any], let actor = o["process"] as? [String: Any],
            let time = o["time"] as? String
        else { return }
        while next < connections.count, connections[next].0 <= time.prefix(26) {
            rule.connected(connections[next].1, host: connections[next].2, time: connections[next].0)
            next += 1
        }
        let me = pid(actor), program = path(actor["executable"])
        switch kind {
        case "fork": if let c = e["child"] as? [String: Any] { rule.fork(me, program, child: pid(c)) }
        case "exit": rule.exit(me)
        case "exec":
            guard let t = e["target"] as? [String: Any] else { return }
            rule.exec(
                pid(t), parent: Int32(t["ppid"] as? Int ?? 0), path: path(t["executable"]), args: Array((e["args"] as? [String] ?? []).prefix(8)),
                script: e["script"] is [String: Any] ? path(e["script"]) : nil, cwd: path(e["cwd"]),
                signed: t["is_platform_binary"] as? Bool == true || t["team_id"] is String, team: t["team_id"] as? String ?? "")
        case "open":
            let file = path(e["file"])
            if (e["fflag"] as? Int ?? 0) & 2 != 0 {
                if FreezeRuleWrites.matter(file) { rule.wrote(me, program, file, time: time) }
            } else {
                rule.open(me, program, file, time: time)
            }
        case "create": rule.wrote(me, program, to(e), time: time)
        // a recording does not say what is a folder: a name with no ending may be
        case "rename": rule.wrote(me, program, to(e), source: path(e["source"]), folder: true, time: time)
        case "link", "clone":
            rule.wrote(
                me, program, path(e["target_dir"]) + "/" + ((e["target_filename"] ?? e["target_name"]) as? String ?? ""), source: path(e["source"]),
                folder: kind == "clone", time: time)
        default: break
        }
    }
    for c in connections[next...] { rule.connected(c.1, host: c.2, time: c.0) }
}

// MARK: the command

func runFreezes() -> Never {
    var args = Array(CommandLine.arguments.dropFirst(2))
    if args.first == "--release", args.count == 2, let after = Int(args[1]) { Holds.spareProcess(after: after) }
    var holds: Holds?
    if args.first == "--hold" {
        guard args.count == 2, let seconds = Int(args[1]), (1...60).contains(seconds) else { fail("--hold takes 1 to 60 seconds") }
        holds = Holds(seconds: seconds)
        args = []
    }
    let rule = FreezeRule { line in
        var line = line
        if let holds, line["freeze"] as? Bool == true, let pid = line["pid"] as? Int { line["held"] = holds.hold(Int32(pid)) }
        guard var data = try? JSONSerialization.data(withJSONObject: line, options: [.withoutEscapingSlashes, .sortedKeys]) else { return }
        data.append(0x0A)
        write(line: data)
    }
    if args.first == "--replay" {
        guard args.count == 3 else { fail("freezes --replay es.ndjson net.ndjson") }
        replay(rule, es: args[1], net: args[2])
        exit(0)
    }
    guard args.isEmpty else { fail("freezes, freezes --hold SECONDS, or freezes --replay es.ndjson net.ndjson") }
    signal(SIGPIPE, SIG_IGN)
    let tracker = DropTracker()
    var client: OpaquePointer?
    let made = es_new_client(&client) { _, m in
        if m.pointee.version >= 2 { tracker.account(m, "\(m.pointee.event_type.rawValue)") }
        feed(rule, m)
    }
    guard made == ES_NEW_CLIENT_RESULT_SUCCESS, let client else {
        fail("no Endpoint Security client (\(made.rawValue)): it needs root, a signed build, and Full Disk Access for the terminal")
    }
    var me = ownToken()
    es_mute_process(client, &me)
    let events = [
        ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_OPEN, ES_EVENT_TYPE_NOTIFY_CREATE,
        ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_LINK, ES_EVENT_TYPE_NOTIFY_CLONE,
    ]
    guard es_subscribe(client, events, UInt32(events.count)) == ES_RETURN_SUCCESS else { fail("es_subscribe refused") }
    watchConnections(rule)
    var stops: [DispatchSourceSignal] = []
    for sig in [SIGTERM, SIGINT, SIGHUP] {
        signal(sig, SIG_IGN)
        let stop = DispatchSource.makeSignalSource(signal: sig, queue: .main)
        stop.setEventHandler { holds?.releaseAll(); exit(0) }
        stop.resume()
        stops.append(stop)
    }
    warn(holds.map { "holding each program the rule finds for \($0.seconds) s, then letting it go" } ?? "writing what would be frozen, and freezing nothing")
    dispatchMain()
}
