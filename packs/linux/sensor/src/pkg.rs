//! Whose a program is: the package it was installed by.
//!
//! Linux has no code signature to say who made a binary. What it has is the
//! package manager's record of which files it put where, and the file's own
//! owner: a program at a path a package owns, owned by root and writable by
//! nobody else, is that package's as long as nobody with root has replaced
//! it. A line's process carries it as `package` (`dpkg:coreutils`,
//! `snap:firefox`), and a program with none is one a person, a build or an
//! installer script put there.
//!
//! dpkg's lists are read here. An RPM or pacman system's programs have no
//! `package` yet.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::os::unix::fs::MetadataExt as _;
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime};

const DPKG: &str = "/var/lib/dpkg/info";
/// How often dpkg's directory is looked at for a change.
const LOOK: Duration = Duration::from_secs(30);

pub struct Packages {
    /// Each path dpkg lists, by its hash under `keyed`, with its package's
    /// place in `names`: a few megabytes where the paths would be thirty.
    dpkg: HashMap<u64, u32>,
    names: Vec<Rc<str>>,
    keyed: RandomState,
    /// dpkg's directory as it was when it was read, and when it was last
    /// looked at.
    read: Option<(SystemTime, Instant)>,
    /// What was found for a file, by its device and inode, at the path it
    /// was found for.
    known: HashMap<(u64, u64), (Box<str>, Option<Rc<str>>)>,
}

impl Packages {
    pub fn new() -> Self {
        Packages {
            dpkg: HashMap::new(),
            names: Vec::new(),
            keyed: RandomState::new(),
            read: None,
            known: HashMap::new(),
        }
    }

    /// The package of the program at `path` on this machine, a file
    /// `dev`/`ino` owned by `uid` with permissions `mode`, when the file at
    /// that path has that number.
    ///
    /// `path` is this machine's for the file. For a program started in the
    /// machine's own mount namespace that is the path it was started by:
    /// putting a file at a packaged path there takes root. In a namespace
    /// of its own a process may mount anything at `/usr/bin/git`, with any
    /// owner and any number, so there the caller gives where this machine
    /// has the file (mounts.rs), and it must be on the same device too
    /// (`elsewhere`): a file served from another filesystem is not the
    /// package's, whatever it says of itself.
    pub fn of(&mut self, path: &str, dev: u64, ino: u64, uid: u32, mode: u32, elsewhere: bool) -> Option<Rc<str>> {
        // a file anyone but root may write is whatever was last written
        if uid != 0 || mode & 0o022 != 0 || !path.starts_with('/') {
            return None;
        }
        self.fresh();
        if let Some((at, found)) = self.known.get(&(dev, ino)) {
            if &**at == path {
                return found.clone();
            }
        }
        let same = std::fs::metadata(path).is_ok_and(|m| {
            // the kernel's number for a device, as the events give it
            let on = (u64::from(libc::major(m.dev())) << 20) | u64::from(libc::minor(m.dev()));
            m.ino() == ino && (!elsewhere || on == dev)
        });
        let found = if same { self.find(path) } else { None };
        if self.known.len() >= 16_384 {
            self.known.clear();
        }
        self.known.insert((dev, ino), (path.into(), found.clone()));
        found
    }

    fn find(&self, path: &str) -> Option<Rc<str>> {
        if let Some(name) = path
            .strip_prefix("/snap/")
            .and_then(|r| r.split('/').next())
        {
            return Some(Rc::from(format!("snap:{name}")));
        }
        if let Some(entry) = path
            .strip_prefix("/nix/store/")
            .and_then(|r| r.split('/').next())
        {
            let name = entry.split_once('-').map_or(entry, |(_, name)| name);
            return Some(Rc::from(format!("nix:{name}")));
        }
        let at = self.dpkg.get(&self.keyed.hash_one(merged(path).as_ref()))?;
        self.names.get(*at as usize).cloned()
    }

    /// Reads dpkg's lists when they have not been read, or have changed.
    fn fresh(&mut self) {
        if self.read.is_some_and(|(_, looked)| looked.elapsed() < LOOK) {
            return;
        }
        let changed = std::fs::metadata(DPKG).and_then(|m| m.modified()).ok();
        let now = Instant::now();
        match (changed, self.read) {
            (Some(changed), Some((read, _))) if changed == read => {
                self.read = Some((read, now));
                return;
            }
            (None, _) => {
                self.read = Some((SystemTime::UNIX_EPOCH, now));
                return;
            }
            (Some(changed), _) => self.read = Some((changed, now)),
        }
        self.dpkg.clear();
        self.names.clear();
        self.known.clear();
        let Ok(entries) = std::fs::read_dir(DPKG) else {
            return;
        };
        for entry in entries.flatten() {
            let file = entry.file_name();
            let Some(package) = file.to_str().and_then(|f| f.strip_suffix(".list")) else {
                continue;
            };
            // `libc6:amd64.list` is libc6's
            let package = package.split(':').next().unwrap_or(package);
            let Ok(list) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let at = self.names.len() as u32;
            self.names.push(Rc::from(format!("dpkg:{package}")));
            for path in list.lines().filter(|p| may_run(p)) {
                self.dpkg
                    .insert(self.keyed.hash_one(merged(path).as_ref()), at);
            }
        }
    }
}

/// Whether a listed path could be a program's: not a manual, a
/// translation, a header or an icon, which are most of what dpkg lists.
fn may_run(path: &str) -> bool {
    const NEVER: &[&str] = &[
        "/usr/share/doc/",
        "/usr/share/man/",
        "/usr/share/locale/",
        "/usr/share/icons/",
        "/usr/share/help/",
        "/usr/share/info/",
        "/usr/share/zoneinfo/",
        "/usr/share/fonts/",
        "/usr/include/",
        "/usr/src/",
    ];
    !NEVER.iter().any(|dir| path.starts_with(dir))
}

/// A path as it is on a system whose /bin, /sbin and /lib are links into
/// /usr, which a package's list may be written from before.
fn merged(path: &str) -> std::borrow::Cow<'_, str> {
    for dir in ["/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"] {
        if path.starts_with(dir) {
            return std::borrow::Cow::Owned(format!("/usr{path}"));
        }
    }
    std::borrow::Cow::Borrowed(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_looked_up_as_usr_has_it() {
        assert_eq!(merged("/bin/ls"), "/usr/bin/ls");
        assert_eq!(merged("/usr/bin/ls"), "/usr/bin/ls");
        assert_eq!(merged("/lib/systemd/systemd"), "/usr/lib/systemd/systemd");
        assert_eq!(merged("/library/x"), "/library/x");
    }

    #[test]
    fn a_file_others_may_write_has_no_package() {
        let mut packages = Packages::new();
        assert_eq!(packages.of("/usr/bin/ls", 1, 2, 1000, 0o755, false), None);
        assert_eq!(packages.of("/usr/bin/ls", 1, 2, 0, 0o777, false), None);
        // nor has a file that is not the one at the path: another number,
        // or from a namespace of its own, the right number on another device
        let ls = std::fs::metadata("/usr/bin/ls").unwrap();
        assert_eq!(packages.of("/usr/bin/ls", 1, ls.ino() + 1, 0, 0o755, false), None);
        assert_eq!(packages.of("/usr/bin/ls", u64::MAX, ls.ino(), 0, 0o755, true), None);
    }

    #[test]
    fn a_snap_and_a_nix_program_are_named_by_their_place() {
        let packages = Packages::new();
        assert_eq!(
            packages
                .find("/snap/firefox/5187/usr/lib/firefox/firefox")
                .as_deref(),
            Some("snap:firefox")
        );
        assert_eq!(
            packages
                .find("/nix/store/abc123-ripgrep-14.1.0/bin/rg")
                .as_deref(),
            Some("nix:ripgrep-14.1.0")
        );
    }
}
