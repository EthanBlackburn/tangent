//! A process's cgroup, by path: on a machine systemd runs, which unit it is
//! part of (`/system.slice/cron.service`, `/user.slice/user-1000.slice/
//! session-3.scope`), and so what started it: a service, a timer, a login.
//!
//! The kernel gives a cgroup's number, which is its directory's inode under
//! /sys/fs/cgroup. The directories are read once, and again when a number
//! comes that they do not hold: a unit started since.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::rc::Rc;
use std::time::{Duration, Instant};

const ROOT: &str = "/sys/fs/cgroup";
/// How long the directories are taken as read: a number not among them is
/// looked for again no sooner.
const FRESH: Duration = Duration::from_millis(250);

#[derive(Default)]
pub struct Cgroups {
    by_id: HashMap<u64, Rc<str>>,
    read: Option<Instant>,
}

impl Cgroups {
    /// The path of cgroup `id`, as /proc/<pid>/cgroup writes one.
    pub fn path(&mut self, id: u64) -> Option<Rc<str>> {
        if let Some(path) = self.by_id.get(&id) {
            return Some(path.clone());
        }
        if self.read.is_some_and(|at| at.elapsed() < FRESH) {
            return None;
        }
        self.by_id.clear();
        walk(Path::new(ROOT), "/", &mut self.by_id);
        self.read = Some(Instant::now());
        self.by_id.get(&id).cloned()
    }
}

fn walk(dir: &Path, name: &str, into: &mut HashMap<u64, Rc<str>>) {
    let Ok(meta) = std::fs::metadata(dir) else {
        return;
    };
    into.insert(meta.ino(), Rc::from(name));
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let child = entry.file_name();
        let child = child.to_string_lossy();
        let path = if name == "/" {
            format!("/{child}")
        } else {
            format!("{name}/{child}")
        };
        walk(&entry.path(), &path, into);
    }
}
