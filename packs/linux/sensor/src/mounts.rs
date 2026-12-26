//! This machine's name for a file a process in another mount namespace
//! touched.
//!
//! A path is as the mount namespace of whoever opened the file has it. A
//! process that makes a namespace of its own (`unshare -m`, any container)
//! can mount a directory under another name there, and `~/.ssh/id_ed25519`
//! is then `/tmp/x/id_ed25519`, which no rule of the pack names. So for a
//! file event from another namespace the kernel's part also sends where the
//! file is within its own filesystem, with the filesystem's device, and
//! here that is put under where the machine's own namespace mounts the
//! filesystem (the first process's mountinfo). A filesystem this namespace does not mount (one
//! made inside the other) has no name here, and the event keeps the other
//! namespace's.

use std::collections::HashMap;
use std::time::{Duration, Instant};

/// The first process's mounts, which are the machine's. The sensor's own
/// may not be: systemd gives a unit a namespace of its own when it hides
/// parts of the system from it.
const MOUNTINFO: [&str; 2] = ["/proc/1/mountinfo", "/proc/self/mountinfo"];
/// How long the mounts are taken as read: a device not among them is
/// looked for again no sooner.
const FRESH: Duration = Duration::from_secs(1);

#[derive(Default)]
pub struct Mounts {
    /// By device, as the kernel numbers one: each mount of it here, the
    /// directory of the filesystem it shows and where it shows it.
    by_dev: HashMap<u64, Vec<(String, String)>>,
    read: Option<Instant>,
}

impl Mounts {
    /// The path here of the file at `within` its filesystem on `dev`.
    pub fn here(&mut self, dev: u64, within: &str) -> Option<String> {
        if !self.by_dev.contains_key(&dev) && !self.read.is_some_and(|at| at.elapsed() < FRESH) {
            let read = MOUNTINFO.iter().find_map(|file| std::fs::read_to_string(file).ok());
            self.by_dev = parse(&read.unwrap_or_default());
            self.read = Some(Instant::now());
        }
        placed(self.by_dev.get(&dev)?, within)
    }
}

/// `within` a filesystem, under the mount that shows the most of its path.
fn placed(mounts: &[(String, String)], within: &str) -> Option<String> {
    let (root, point) = mounts
        .iter()
        .filter(|(root, _)| {
            root == "/"
                || within == root
                || within.strip_prefix(root.as_str()).is_some_and(|rest| rest.starts_with('/'))
        })
        .max_by_key(|(root, _)| root.len())?;
    let rest = if root == "/" { within } else { &within[root.len()..] };
    Some(match (point.as_str(), rest) {
        ("/", "") => "/".to_string(),
        ("/", rest) => rest.to_string(),
        (point, "/") => point.to_string(),
        (point, rest) => format!("{point}{rest}"),
    })
}

/// mountinfo's lines: `36 35 98:0 /root /mount/point options ... - type source options`.
fn parse(mountinfo: &str) -> HashMap<u64, Vec<(String, String)>> {
    let mut by_dev: HashMap<u64, Vec<(String, String)>> = HashMap::new();
    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        let (Some(dev), Some(root), Some(point)) = (fields.nth(2), fields.next(), fields.next()) else {
            continue;
        };
        let Some((major, minor)) = dev.split_once(':') else { continue };
        let (Ok(major), Ok(minor)) = (major.parse::<u64>(), minor.parse::<u64>()) else { continue };
        by_dev.entry((major << 20) | minor).or_default().push((unescaped(root), unescaped(point)));
    }
    by_dev
}

/// A mountinfo field with its `\040` and the like read back: a space, a
/// tab, a newline and a backslash are written as three octal digits.
fn unescaped(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).filter(|d| bytes[i] == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match octal {
            Some(d) => {
                out.push(((d[0] - b'0') << 6) | ((d[1] - b'0') << 3) | (d[2] - b'0'));
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: &str = "\
24 1 259:1 / / rw,relatime shared:1 - ext4 /dev/root rw
90 24 259:2 / /home rw shared:40 - ext4 /dev/nvme1n1 rw
91 24 259:2 /dev/My\\040Files /mnt/files rw shared:41 - ext4 /dev/nvme1n1 rw
95 24 0:44 / /run/user/1000 rw - tmpfs tmpfs rw
";

    /// A file bound under another name in a namespace of its own has, here,
    /// the name its filesystem is mounted by.
    #[test]
    fn a_file_is_named_as_this_machine_mounts_its_filesystem() {
        let mounts = parse(INFO);
        let of = |major: u64, minor: u64, within: &str| placed(mounts.get(&((major << 20) | minor))?, within);
        // the root filesystem's file, whatever the other namespace called it
        assert_eq!(of(259, 1, "/etc/shadow").as_deref(), Some("/etc/shadow"));
        // a filesystem mounted at a directory
        assert_eq!(of(259, 2, "/dev/.ssh/id_ed25519").as_deref(), Some("/home/dev/.ssh/id_ed25519"));
        assert_eq!(of(259, 2, "/").as_deref(), Some("/home"));
        // the mount that shows the most of the path, its escapes read back
        assert_eq!(of(259, 2, "/dev/My Files/a b").as_deref(), Some("/mnt/files/a b"));
        assert_eq!(of(259, 2, "/dev/My Files").as_deref(), Some("/mnt/files"));
        // a directory that only starts like the mount's is not under it
        assert_eq!(of(259, 2, "/dev/My Files2/x").as_deref(), Some("/home/dev/My Files2/x"));
        // a filesystem made in the other namespace is mounted nowhere here
        assert_eq!(of(0, 99, "/x"), None);
    }
}
