//! `tangent-sensor daemon`: the capture, for whoever root lets connect.
//!
//!   tangent-sensor daemon [--socket /run/tangent/1000/es.sock]
//!
//! It runs as root under systemd, so that a person's `tangent` never needs
//! sudo after the install and no model, plugin or network code runs as
//! root. It serves one reader: it waits for a connection on its socket,
//! writes the capture to it (main.rs) with the connecting process named as
//! the capture, and ends when that reader goes. While nobody is connected
//! the kernel's part is not loaded, and the machine pays nothing.
//!
//! Who may connect is root's to say, and is said by the socket itself:
//! systemd makes it, one for a user, in a directory only that user may
//! enter (`tangent-sensor@<uid>.socket`, which `tangent up` has root
//! enable; the directory is root's, and the socket's own mode is what
//! keeps others out), and hands it to the daemon when someone connects. What it
//! serves is every user's activity on the machine, so letting a user read
//! it is a thing root does on purpose. The daemon checks again who is on
//! the other end: the socket's owner, or root.
//!
//! Started by hand with `--socket`, it makes the socket itself, for root
//! alone.

use std::io::Write;
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;

use anyhow::{bail, Context, Result};

/// The first descriptor systemd hands a unit it starts for a socket.
const LISTEN_FDS_START: i32 = 3;

/// The socket systemd made and is handing over, when it has.
fn handed() -> Option<UnixListener> {
    let for_me = std::env::var("LISTEN_PID").ok()?.parse::<u32>().ok()? == std::process::id();
    let fds = std::env::var("LISTEN_FDS").ok()?.parse::<i32>().ok()?;
    if !for_me || fds < 1 {
        return None;
    }
    // SAFETY: systemd passes the listening socket as descriptor 3, and says
    // so in the two variables just read; nothing else here uses it.
    Some(unsafe { UnixListener::from_raw_fd(LISTEN_FDS_START) })
}

/// Who is on the other end of `stream`: its process and its user.
fn peer(stream: &UnixStream) -> Result<(u32, u32)> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `cred` and `len` are this frame's, and the kernel fills at
    // most `len` bytes of the one.
    let got = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    if got != 0 {
        bail!("asking who connected: {}", std::io::Error::last_os_error());
    }
    Ok((cred.pid as u32, cred.uid))
}

/// The user a socket is for: its file's owner.
fn owner(listener: &UnixListener) -> Result<u32> {
    let addr = listener
        .local_addr()
        .context("reading the socket's address")?;
    let path = addr.as_pathname().context("the socket has no path")?;
    Ok(std::fs::metadata(path)
        .with_context(|| format!("reading {}", path.display()))?
        .uid())
}

pub fn run(mut args: impl Iterator<Item = String>) -> Result<()> {
    let mut socket = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                socket = Some(PathBuf::from(args.next().context("--socket takes a path")?))
            }
            other => bail!("unknown daemon argument: {other}"),
        }
    }
    let listener = match (handed(), socket) {
        (Some(handed), _) => handed,
        (None, Some(path)) => {
            let _ = std::fs::remove_file(&path);
            let made =
                UnixListener::bind(&path).with_context(|| format!("binding {}", path.display()))?;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .with_context(|| format!("closing {} to others", path.display()))?;
            made
        }
        (None, None) => bail!(
            "no socket: systemd hands one over (tangent-sensor@.socket), or --socket names one"
        ),
    };
    let allowed = owner(&listener)?;

    // One reader, then the end: systemd keeps the socket, and starts this
    // again for the next.
    loop {
        if crate::stopping() {
            return Ok(());
        }
        let (mut stream, _) = match listener.accept() {
            Ok(accepted) => accepted,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("waiting for a reader"),
        };
        let (pid, uid) = peer(&stream)?;
        if uid != 0 && uid != allowed {
            let refused = format!(
                "{{\"daemon_error\":\"not_permitted\",\"message\":\"this capture is user {allowed}'s to read, and you are user {uid}\"}}\n"
            );
            let _ = stream.write_all(refused.as_bytes());
            continue;
        }
        crate::warn(&format!("a reader connected: process {pid}, user {uid}"));
        let mut said_ready = false;
        let captured = crate::capture(&mut stream, Some(pid), &mut |to| {
            said_ready = to.write_all(b"{\"daemon_ready\":true}\n").is_ok();
        });
        if let Err(e) = &captured {
            // the reader is told why there is no capture
            if !said_ready {
                let message = serde_json::json!({"daemon_error": "sensor_failed", "message": format!("{e:#}")});
                let _ = writeln!(stream, "{message}");
            }
        }
        return captured;
    }
}
