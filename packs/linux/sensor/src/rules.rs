//! Which files' events are written: the ones a rule of the pack's
//! paths.txt could match. Plugin linux reads the same file (../src/paths.rs)
//! and names each path's group; here a path either may matter or does not.
//!
//! A build opens a hundred thousand files a second, and none of them is a
//! key or a login script. Left to the plugin, each would be a line written,
//! sent and parsed to be dropped.

use std::borrow::Cow;

struct Rule {
    /// what runs on its own: a file every shell and every `ls -l` reads,
    /// so only a write to it is an event
    persistence: bool,
    /// the path starts with this (`~/` for a user's home)
    prefix: &'static str,
    /// and holds this anywhere after the prefix
    within: &'static str,
    /// and ends with this
    suffix: &'static str,
}

pub struct Rules(Vec<Rule>);

/// `/home/<name>/...` and `/root/...` as `~/...`.
pub fn tilde(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix("/root/") {
        return Cow::Owned(format!("~/{rest}"));
    }
    if let Some((name, rest)) = path.strip_prefix("/home/").and_then(|r| r.split_once('/')) {
        if !name.is_empty() {
            return Cow::Owned(format!("~/{rest}"));
        }
    }
    Cow::Borrowed(path)
}

impl Rules {
    /// The rules of the pack's paths.txt.
    pub fn load() -> Self {
        Rules(
            include_str!("../../paths.txt")
                .lines()
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| {
                    let mut part = l.split('|').map(str::trim);
                    let mut next = || part.next().unwrap_or("");
                    Rule {
                        persistence: next() == "persistence",
                        prefix: next(),
                        within: next(),
                        suffix: next(),
                    }
                })
                .collect(),
        )
    }

    /// The first rule that matches `path`, which is the one that names its
    /// group.
    fn rule(&self, path: &str) -> Option<&Rule> {
        let p = tilde(path);
        self.0.iter().find(|r| {
            p.starts_with(r.prefix)
                && p[r.prefix.len()..].contains(r.within)
                && p.ends_with(r.suffix)
        })
    }

    /// Whether any rule matches `path`.
    pub fn matches(&self, path: &str) -> bool {
        self.rule(path).is_some()
    }

    /// Whether the directory `dir` holds, or is on the way to, files a rule
    /// names: `~/.ssh` and `~/.config` do, and `x/.git` does, for its
    /// hooks. A rename of one moves every such file under it to another
    /// name, or brings files to theirs, with no event on any of them.
    pub fn covers(&self, dir: &str) -> bool {
        let mut d = tilde(dir).into_owned();
        d.push('/');
        self.0.iter().any(|r| {
            if !r.prefix.is_empty() {
                return r.prefix.starts_with(d.as_str());
            }
            // a rule for a name wherever it is: the directory's end is the
            // start of that name (`/.git/` of `/.git/hooks/`), or all of it
            let name = if r.within.is_empty() { r.suffix } else { r.within };
            name.char_indices()
                .filter(|(_, c)| *c == '/')
                .any(|(at, _)| at > 0 && d.ends_with(&name[..=at]))
        })
    }

    /// Whether a read of `path` is an event: of a file a rule matches, but
    /// for what runs on its own, as the plugin keeps them (`read_matters`
    /// in ../src/paths.rs).
    pub fn read_matters(&self, path: &str) -> bool {
        self.rule(path).is_some_and(|r| !r.persistence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_a_rule_names_matters_and_a_build_file_does_not() {
        let rules = Rules::load();
        for path in [
            "/home/dev/.ssh/id_ed25519",
            "/root/.aws/credentials",
            "/home/dev/code/app/.env",
            "/home/dev/code/app/.env.production",
            "/home/dev/.config/google-chrome/Default/Login Data",
            "/home/dev/snap/firefox/common/.mozilla/firefox/abc.default/logins.json",
            "/home/dev/code/app/CLAUDE.md",
            "/home/dev/code/app/.git/hooks/pre-commit",
            "/home/dev/.config/systemd/user/updater.service",
            "/etc/cron.d/backup",
            "/etc/shadow",
            "/etc/ssh/ssh_host_ed25519_key",
            "/usr/lib/python3/dist-packages/evil.pth",
            "/home/dev/.claude/projects",
        ] {
            assert!(rules.matches(path), "{path}");
        }
        for path in [
            "/home/dev/code/app/src/main.rs",
            "/usr/lib/x86_64-linux-gnu/libc.so.6",
            "/etc/ld.so.cache",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/home/dev/.cache/pip/http/a/b",
            "/run/systemd/transient/session-3.scope",
            "/home/.ssh/id_ed25519",
        ] {
            assert!(!rules.matches(path), "{path}");
        }
    }

    /// A directory that holds what a rule names is one whose move matters.
    #[test]
    fn a_directory_of_watched_files_is_covered() {
        let rules = Rules::load();
        for dir in [
            "/home/dev/.ssh",
            "/home/dev/.config",
            "/home/dev/.config/systemd",
            "/home/dev/.config/systemd/user",
            "/root/.aws",
            "/home/dev/code/x/.git",
            "/home/dev/code/x/.git/hooks",
            "/home/dev/code/x/.github",
            "/home/dev/code/x/.claude",
            "/etc/systemd",
        ] {
            assert!(rules.covers(dir), "{dir}");
        }
        for dir in ["/home/dev/code/x/src", "/home/dev/Downloads", "/tmp/x", "/home/dev/.sshd", "/usr/lib/x86_64-linux-gnu"] {
            assert!(!rules.covers(dir), "{dir}");
        }
    }

    /// A read of a key is an event, and of a file every program reads is
    /// not; a write to either is.
    #[test]
    fn a_read_of_what_runs_on_its_own_is_no_event() {
        let rules = Rules::load();
        assert!(rules.read_matters("/home/dev/.ssh/id_ed25519"));
        assert!(rules.read_matters("/etc/shadow"));
        assert!(!rules.read_matters("/etc/passwd"));
        assert!(!rules.read_matters("/home/dev/.bashrc"));
        assert!(rules.matches("/home/dev/.bashrc"));
    }
}
