//! tangent-sensor: the linux pack's sensor. It writes the events plugin
//! linux reads, one JSON line each, to stdout:
//!
//!   sudo tangent-sensor [--monitor PID] > capture.ndjson
//!
//! `--monitor` names the process that reads the capture, which a `linux`
//! source gives as itself: after the lines of what was running comes one
//! that says so, `{"monitor": {"pid": N}}`, and plugin linux leaves out
//! what that process and the programs under it do from then on. Reading
//! every file event is what spyware looks like.
//!
//! The kernel's part (bpf/sensor.bpf.c) is eBPF: programs the kernel checks
//! and then runs at the points where a program is started, a process is
//! made or ends, a file is opened, written, renamed or removed, and a
//! connection begins. This file loads them, reads what they send, and
//! writes each as a line in the shape of the macos pack's sensor's
//! (event.rs).
//!
//!   tangent-sensor daemon [--socket PATH]
//!
//! As a daemon it writes the same lines to whoever connects to its socket
//! (daemon.rs), which is how a `linux` source reads it with no sudo: root
//! starts the daemon, once, and says who may connect.
//!
//! It needs root, and a kernel of 5.11 or later built with BTF.

mod cgroup;
mod clock;
mod daemon;
mod dns;
mod env;
mod event;
mod hash;
mod mounts;
mod pkg;
mod procs;
mod rules;

mod skel {
    #![allow(
        clippy::all,
        dead_code,
        non_camel_case_types,
        non_snake_case,
        non_upper_case_globals
    )]
    include!(concat!(env!("OUT_DIR"), "/sensor.skel.rs"));
}

use std::cell::{Cell, RefCell};
use std::io::Write;
use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use libbpf_rs::skel::{OpenSkel as _, Skel as _, SkelBuilder as _};
use libbpf_rs::{MapCore as _, MapFlags, RingBufferBuilder};

use event::Events;
use skel::SensorSkelBuilder;

/// Set by a signal to stop: the loop ends at its next turn.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

pub fn warn(what: &str) {
    eprintln!("tangent-sensor: {what}");
}

/// The lines, written whole to whoever reads the capture. When the reader
/// has gone the capture is over: `gone` is set, and nothing more is written.
struct Out<'a> {
    to: std::io::BufWriter<&'a mut dyn Write>,
    gone: &'a Cell<bool>,
}

impl Out<'_> {
    fn line(&mut self, value: &serde_json::Value) {
        if self.gone.get() {
            return;
        }
        let wrote = serde_json::to_writer(&mut self.to, value)
            .map_err(std::io::Error::from)
            .and_then(|()| self.to.write_all(b"\n"));
        self.wrote(wrote);
    }

    fn flush(&mut self) {
        if !self.gone.get() {
            let flushed = self.to.flush();
            self.wrote(flushed);
        }
    }

    fn wrote(&self, wrote: std::io::Result<()>) {
        if let Err(e) = wrote {
            if e.kind() != std::io::ErrorKind::BrokenPipe {
                warn(&format!("writing the capture: {e}"));
            }
            self.gone.set(true);
        }
    }
}

/// How many records of each kind the kernel's part has dropped since it
/// was loaded: each CPU's count, summed.
fn dropped(map: &libbpf_rs::Map) -> Result<[u64; event::KINDS]> {
    let mut total = [0u64; event::KINDS];
    for (kind, total) in total.iter_mut().enumerate() {
        let key = (kind as u32).to_ne_bytes();
        let Some(cpus) = map
            .lookup_percpu(&key, MapFlags::ANY)
            .context("reading what was dropped")?
        else {
            continue;
        };
        *total = cpus
            .iter()
            .filter_map(|v| Some(u64::from_ne_bytes(v.get(..8)?.try_into().ok()?)))
            .sum();
    }
    Ok(total)
}

/// The capture, written to `to` until a signal stops it or `to` has no
/// reader. `monitor` is the process that reads it, named after the lines of
/// what was running. `ready` is called once the kernel's part is loaded and
/// attached, before the first line.
pub fn capture(
    to: &mut dyn Write,
    monitor: Option<u32>,
    ready: &mut dyn FnMut(&mut dyn Write),
) -> Result<()> {
    // SAFETY: geteuid reads this process's id.
    if unsafe { libc::geteuid() } != 0 {
        bail!("not root: run it with sudo");
    }
    // A kernel before 5.11 counts a program's maps against this limit.
    let unlimited = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: setrlimit reads the struct it is given.
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlimited) };

    let mut object = MaybeUninit::uninit();
    let mut open = SensorSkelBuilder::default()
        .open(&mut object)
        .context("opening the kernel's part")?;
    // This machine's mount namespace, which is the sensor's own: systemd
    // gives a unit one of its own when it is told to hide parts of the
    // system from it, so the first process's is asked, as root may.
    let host_mntns = procs::mount_namespace("/proc/1")
        .or_else(|| procs::mount_namespace("/proc/self"))
        .unwrap_or(0);
    let settings = open
        .maps
        .rodata_data
        .as_deref_mut()
        .context("the kernel's part has no settings")?;
    settings.self_pid = std::process::id();
    settings.host_mntns = host_mntns;
    // a slot a CPU for each program's record in the making
    let cpus = libbpf_rs::num_possible_cpus().context("counting CPUs")? as u32;
    for map in [
        &mut open.maps.exec_buf,
        &mut open.maps.open_buf,
        &mut open.maps.close_buf,
        &mut open.maps.unlink_buf,
        &mut open.maps.rename_buf,
        &mut open.maps.symlink_buf,
        &mut open.maps.link_buf,
        &mut open.maps.truncate_buf,
        &mut open.maps.sysclose_buf,
    ] {
        map.set_max_entries(cpus)
            .context("sizing a program's buffer")?;
    }
    let mut skel = open.load().context(
        "loading the kernel's part: it needs a kernel of 5.11 or later with BTF (/sys/kernel/btf/vmlinux)",
    )?;
    skel.attach().context("attaching the kernel's part")?;
    // The DNS answers, for a connection's host name: read where packets
    // reach the machine's processes, which is every cgroup's root. The
    // capture is whole without them, and a connection is then its address.
    let _answers = match std::fs::File::open("/sys/fs/cgroup") {
        Ok(root) => {
            use std::os::fd::AsRawFd as _;
            skel.progs
                .on_ingress
                .attach_cgroup(root.as_raw_fd())
                .map_err(|e| {
                    warn(&format!(
                        "DNS answers are not read, so a connection has no host name: {e}"
                    ))
                })
                .ok()
        }
        Err(e) => {
            warn(&format!(
                "DNS answers are not read, so a connection has no host name: /sys/fs/cgroup: {e}"
            ));
            None
        }
    };

    ready(to);
    let events = RefCell::new(Events::new(host_mntns));
    let gone = Cell::new(false);
    let out = RefCell::new(Out {
        to: std::io::BufWriter::with_capacity(256 * 1024, to),
        gone: &gone,
    });

    // What was already running, ahead of the first event: the programs are
    // attached, so what starts from here on is an event's, and a process in
    // both is the same process said twice.
    {
        let mut events = events.borrow_mut();
        let events = &mut *events;
        let now = events.clock.now();
        let running = procs::running(&events.clock, &mut events.cgroups, &mut events.packages);
        let mut out = out.borrow_mut();
        for (process, command) in running {
            out.line(&procs::ps_line(&now, &process, &command));
            events.procs.put(process);
        }
        // Whoever reads the capture, named once it is known as a process: a
        // pid that is nobody's now would name whoever took it next.
        if let Some(pid) = monitor.filter(|pid| events.procs.get(*pid).is_some()) {
            out.line(&serde_json::json!({"time": events.clock.now(), "monitor": {"pid": pid}}));
        }
        out.flush();
    }

    let mut lines = Vec::new();
    let mut ring = RingBufferBuilder::new();
    ring.add(&skel.maps.events, |record: &[u8]| {
        lines.clear();
        events.borrow_mut().lines(record, &mut lines);
        let mut out = out.borrow_mut();
        for line in &lines {
            out.line(line);
        }
        0
    })
    .context("reading the kernel's part")?;
    let ring = ring.build().context("reading the kernel's part")?;

    let mut lost = [0u64; event::KINDS];
    let mut said = Instant::now();
    while !STOP.load(Ordering::Relaxed) && !gone.get() {
        match ring.poll(Duration::from_millis(100)) {
            Ok(()) => {}
            Err(e) if e.kind() == libbpf_rs::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("reading the kernel's part"),
        }
        out.borrow_mut().flush();
        if said.elapsed() < Duration::from_secs(1) {
            continue;
        }
        said = Instant::now();
        // What the ring had no room for while the reader was too slow.
        let now = dropped(&skel.maps.dropped)?;
        let mut each = Vec::new();
        for kind in 0..event::KINDS {
            let more = now[kind].saturating_sub(lost[kind]);
            if more > 0 {
                events.borrow_mut().lost(kind as u32, more);
                each.push(format!("{more} {}", event::name(kind as u32)));
            }
        }
        lost = now;
        if !each.is_empty() {
            warn(&format!(
                "the kernel dropped events the reader was too slow to take, and they are not in the capture: {}",
                each.join(", ")
            ));
        }
    }
    out.borrow_mut().flush();
    Ok(())
}

/// Whether a signal has asked the sensor to stop.
pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

fn main() {
    // SAFETY: the handler only stores to an atomic.
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut monitor = None;
    let mut args = std::env::args().skip(1).peekable();
    if args.peek().map(String::as_str) == Some("daemon") {
        args.next();
        if let Err(e) = daemon::run(args) {
            warn(&format!("{e:#}"));
            std::process::exit(1);
        }
        return;
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" => {
                println!("tangent-sensor {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            "--monitor" => match args.next().and_then(|pid| pid.parse::<u32>().ok()) {
                Some(pid) => monitor = Some(pid),
                None => {
                    warn("--monitor takes a pid");
                    std::process::exit(2);
                }
            },
            other => {
                warn(&format!("unknown argument: {other}"));
                std::process::exit(2);
            }
        }
    }
    let mut stdout = std::io::stdout();
    if let Err(e) = capture(&mut stdout, monitor, &mut |_| {}) {
        warn(&format!("{e:#}"));
        std::process::exit(1);
    }
}
