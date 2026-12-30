//! The watch ends when the app it runs from is replaced.
//!
//! Tangent.app is replaced where it stands: by a newer one dragged over it,
//! by `brew upgrade`, by an update. The watch launchd started goes on
//! running, from a file that is no longer in the app, as the version before.
//!
//! One that finds the program at its own path is no longer the one it was
//! started from stops as a signal stops it, and launchd, which keeps it
//! alive, starts the new one. The sensor and the menu bar do the same
//! (`packs/macos/sensor/replaced.swift`).
//!
//! Only the watch launchd runs does this. Ended, any other would stay ended.

use std::path::Path;
use std::time::Duration;

/// How often the program's file is looked at.
const EVERY: Duration = Duration::from_secs(5);

/// What tells the file at a path from another put in its place, and one
/// that is still being written from one that is whole.
#[derive(Clone, Copy, Debug, PartialEq)]
struct ProgramFile {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl ProgramFile {
    #[cfg(unix)]
    fn at(path: &Path) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(path).ok()?;
        Some(Self {
            device: meta.dev(),
            inode: meta.ino(),
            size: meta.size(),
            changed: (meta.mtime(), meta.mtime_nsec()),
        })
    }

    #[cfg(not(unix))]
    fn at(_path: &Path) -> Option<Self> {
        None
    }

    fn is_same_file(&self, other: &Self) -> bool {
        (self.device, self.inode) == (other.device, other.inode)
    }
}

/// The looks at a program's file, and what the one before saw.
struct Looks {
    started_from: ProgramFile,
    last: Option<ProgramFile>,
}

impl Looks {
    /// One look. Replaced is another file than the one started from that
    /// was the same at the look before: an app being copied into place has
    /// a program that is not whole yet, and is not started on. A path with
    /// nothing at it is the moment between the old app and the new.
    fn replaced(&mut self, now: Option<ProgramFile>) -> bool {
        let replaced =
            now.is_some_and(|now| !now.is_same_file(&self.started_from) && self.last == Some(now));
        self.last = now;
        replaced
    }
}

/// Whether launchd runs this process as `job`: it names the job to what it
/// starts.
fn is_launchd_job(job: &str) -> bool {
    std::env::var("XPC_SERVICE_NAME").is_ok_and(|name| name == job)
}

/// Ends this process as a signal does once its program has been replaced,
/// when launchd runs it as `job`. The file it was started from is read
/// here and not later, when the one at the path may be the new one already.
pub fn end_when_replaced(job: &str) {
    if !is_launchd_job(job) {
        return;
    }
    let Some((path, started_from)) = std::env::current_exe()
        .ok()
        .and_then(|path| ProgramFile::at(&path).map(|file| (path, file)))
    else {
        return;
    };
    tokio::spawn(async move {
        let mut looks = Looks {
            started_from,
            last: None,
        };
        loop {
            tokio::time::sleep(EVERY).await;
            if looks.replaced(ProgramFile::at(&path)) {
                break;
            }
        }
        println!(
            "Tangent.app was replaced: stopping, for launchd to start the watch that is in it now."
        );
        // the signal the pipeline hears, and that ends a watch which has
        // not started one yet
        #[cfg(unix)]
        unsafe {
            libc::kill(libc::getpid(), libc::SIGTERM)
        };
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(inode: u64, size: u64) -> ProgramFile {
        ProgramFile {
            device: 1,
            inode,
            size,
            changed: (100, 0),
        }
    }

    /// The program it was started from, looked at however often, is not a
    /// replacement, and neither is a path with nothing at it.
    #[test]
    fn the_same_file_and_no_file_are_not_a_replacement() {
        let mut looks = Looks {
            started_from: file(7, 10),
            last: None,
        };
        assert!(!looks.replaced(Some(file(7, 10))));
        assert!(!looks.replaced(Some(file(7, 10))));
        assert!(!looks.replaced(None));
        assert!(!looks.replaced(None));
    }

    /// Another file at the path is a replacement once it has stopped
    /// changing: seen twice the same, and not while it is being copied.
    #[test]
    fn another_file_is_a_replacement_once_it_is_whole() {
        let mut looks = Looks {
            started_from: file(7, 10),
            last: None,
        };
        assert!(!looks.replaced(Some(file(8, 3))), "first seen");
        assert!(!looks.replaced(Some(file(8, 6))), "still being written");
        assert!(!looks.replaced(Some(file(8, 12))), "whole, and seen once");
        assert!(looks.replaced(Some(file(8, 12))));
    }

    /// The old app gone and the new one not there yet, then there.
    #[test]
    fn a_gap_between_the_old_file_and_the_new_is_waited_out() {
        let mut looks = Looks {
            started_from: file(7, 10),
            last: None,
        };
        assert!(!looks.replaced(None));
        assert!(!looks.replaced(Some(file(9, 12))));
        assert!(looks.replaced(Some(file(9, 12))));
    }
}
