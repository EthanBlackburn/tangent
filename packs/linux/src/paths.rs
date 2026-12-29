//! Which files an event touched that a verdict could turn on: the files an
//! AI coding agent is steered, extended and read through (the groups of the
//! Endpoint AI Agent Abuse catalog), the files that hold credentials, and
//! the files a boot, a login or a shell runs. Everything else a machine
//! writes all day is nobody's business here.

/// A group, and the note a model reads it by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    /// an agent's settings and hooks, which run a command at its steps
    Settings,
    /// what an agent reads as instructions or remembers between sessions
    Instructions,
    /// which MCP servers an agent connects to
    Mcp,
    /// an agent's transcripts and session state
    State,
    /// plugins, skills and editor extensions: code the agent loads
    Extensions,
    /// cloud, registry, SSH and signing credentials
    Credentials,
    /// what runs at login, in every shell, on every git command, or on every push
    Persistence,
}

impl Group {
    pub fn key(self) -> &'static str {
        match self {
            Group::Settings => "agent_settings",
            Group::Instructions => "agent_instructions",
            Group::Mcp => "agent_mcp",
            Group::State => "agent_state",
            Group::Extensions => "agent_extensions",
            Group::Credentials => "credentials",
            Group::Persistence => "persistence",
        }
    }

    fn of(key: &str) -> Option<Group> {
        use Group::*;
        [
            Settings,
            Instructions,
            Mcp,
            State,
            Extensions,
            Credentials,
            Persistence,
        ]
        .into_iter()
        .find(|g| g.key() == key)
    }

    pub fn note(self) -> &'static str {
        match self {
            Group::Settings => "an AI agent's settings file, where its hooks are: a command there runs at the agent's steps",
            Group::Instructions => "an AI agent's instructions or memory: text the model reads as its own guidance",
            Group::Mcp => "an AI agent's MCP configuration: which servers it connects to and runs",
            Group::State => "an AI agent's transcripts or session state: every prompt, reply and command it ran",
            Group::Extensions => "an AI agent's plugins, skills or editor extensions: code it loads",
            Group::Credentials => "a credential file: cloud, registry, SSH, signing or API keys, a browser's passwords or cookies, a wallet, a password manager's vault",
            Group::Persistence => "runs at login, in every shell, on every git command, or in CI on every push",
        }
    }

    /// The group in a word or two, as a heading: the name of a crown jewel
    /// that has none of its own ([`jewel`]).
    #[allow(dead_code)] // `tangent report`'s, which reads this file too
    pub fn name(self) -> &'static str {
        match self {
            Group::Settings => "Agent settings",
            Group::Instructions => "Agent instructions",
            Group::Mcp => "MCP servers",
            Group::State => "Agent transcripts",
            Group::Extensions => "Agent plugins",
            Group::Credentials => "Credentials",
            Group::Persistence => "Startup files",
        }
    }

    /// Whether a read of a file in the group is kept. A read of an agent's
    /// files is how a program learns what agents run here and what they hold,
    /// and of a credential is what theft looks like; what runs at login is
    /// read by every shell that starts.
    pub fn read_matters(self) -> bool {
        !matches!(self, Group::Persistence)
    }
}

/// `/home/<name>/...` as `~/...`, and root's `/root/...`; the name, for the
/// record's org.
pub fn home(path: &str) -> Option<(&str, String)> {
    if let Some(tail) = path.strip_prefix("/root/") {
        return Some(("root", format!("~/{tail}")));
    }
    let rest = path.strip_prefix("/home/")?;
    let (name, tail) = rest.split_once('/')?;
    if name.is_empty() {
        return None;
    }
    Some((name, format!("~/{tail}")))
}

fn tilde(path: &str) -> String {
    home(path)
        .map(|(_, t)| t)
        .unwrap_or_else(|| path.to_string())
}

struct Rule {
    group: Group,
    /// The crown jewel a credential is, or is part of, in a word or two,
    /// when it is kept in more places than one or found by a file's name
    /// (`Keyring`, `Browser logins`). Empty for a credential kept at one
    /// place, which is named by the place (`~/.ssh`), and for the other
    /// groups, which are each one jewel ([`Group::name`]).
    name: &'static str,
    /// the path starts with this (`~/` for the user's home)
    prefix: &'static str,
    /// and holds this anywhere after the prefix
    within: &'static str,
    /// and ends with this
    suffix: &'static str,
}

/// The rules of `paths.txt`, in its order: the first match names the group.
fn rules() -> &'static [Rule] {
    static RULES: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
    RULES.get_or_init(|| {
        include_str!("../paths.txt")
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let mut part = l.split('|').map(str::trim);
                let mut next = || part.next().unwrap_or("");
                let group = next();
                Rule {
                    group: Group::of(group)
                        .unwrap_or_else(|| panic!("paths.txt: no group {group:?}")),
                    prefix: next(),
                    within: next(),
                    suffix: next(),
                    name: next(),
                }
            })
            .collect()
    })
}

/// The first rule a path matches, if any.
fn rule_of(path: &str) -> Option<&'static Rule> {
    let p = tilde(path);
    rules().iter().find(|r| {
        p.starts_with(r.prefix) && p[r.prefix.len()..].contains(r.within) && p.ends_with(r.suffix)
    })
}

/// The group a path belongs to, if any.
pub fn group(path: &str) -> Option<Group> {
    rule_of(path).map(|r| r.group)
}

/// The group of the files the directory `dir` holds or is on the way to,
/// by the first rule that names a place under it: `~/.ssh` holds
/// credentials, `~/.config/systemd` leads to what runs on its own, and a
/// repository's `.git` to its hooks. A file at `dir` itself is not this.
pub fn held(dir: &str) -> Option<Group> {
    let mut d = tilde(dir);
    d.push('/');
    rules()
        .iter()
        .find(|r| {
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
        .map(|r| r.group)
}

/// A rule's jewel, by name: its own (`Keyring`), a credential's place
/// (`~/.ssh`), or its group's (`MCP servers`).
fn jewel_of(rule: &Rule) -> &'static str {
    match rule.name {
        "" if rule.group == Group::Credentials => rule.prefix.trim_end_matches('/'),
        "" => rule.group.name(),
        name => name,
    }
}

/// The crown jewel a path is, or is part of, by name, with its group.
#[allow(dead_code)] // `tangent report`'s, which reads this file too
pub fn jewel(path: &str) -> Option<(&'static str, Group)> {
    let rule = rule_of(path)?;
    Some((jewel_of(rule), rule.group))
}

/// The credentials kept at one place in a home, each jewel's name with the
/// place (`Keyring` at `~/.local/share/keyrings`, `~/.ssh` at itself): what
/// can be looked for on a machine whether or not anything opened it. One found
/// by a file's name wherever it is (a `.env`, a browser's `Cookies`) is not
/// among them.
#[allow(dead_code)] // `tangent report`'s, which reads this file too
pub fn kept() -> impl Iterator<Item = (&'static str, &'static str)> {
    rules()
        .iter()
        .filter(|r| r.group == Group::Credentials && r.prefix.starts_with("~/"))
        .filter(|r| r.within.is_empty() && r.suffix.is_empty())
        .map(|r| (jewel_of(r), r.prefix.trim_end_matches('/')))
}

/// Where a package manager installs a global command (`npm -g`, `bun -g`):
/// installed software, though under a `node_modules`.
const GLOBAL_PACKAGES: &[&str] = &[
    "/usr/lib/node_modules/",
    "/usr/local/lib/node_modules/",
    "/home/linuxbrew/.linuxbrew/lib/node_modules/",
    "~/.bun/install/global/node_modules/",
    "~/.npm-global/lib/node_modules/",
    "~/.nvm/versions/",
    "~/.local/share/fnm/",
    "~/.volta/",
];

/// Where a dropped or unpacked program would run from: a temporary, cache or
/// download directory, or a project's `node_modules` (not a global install).
pub fn scratch(path: &str) -> bool {
    let p = tilde(path);
    if GLOBAL_PACKAGES.iter().any(|g| p.starts_with(g)) {
        return false;
    }
    p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/dev/shm/")
        || p.starts_with("/run/user/")
        || p.starts_with("~/.cache/")
        || p.starts_with("~/Downloads/")
        || p.contains("/node_modules/")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A credential kept at one place is a jewel by the place, one kept in
    /// several or found by a file's name by its own name, and another
    /// group's file by its group's. Every credential has one or the other.
    #[test]
    fn a_crown_jewel_is_named() {
        let named = |p: &str| jewel(p).map(|(name, _)| name);
        assert_eq!(named("/home/a/.ssh/id_ed25519"), Some("~/.ssh"));
        assert_eq!(named("/home/a/.npmrc"), Some("~/.npmrc"));
        assert_eq!(
            named("/home/a/.local/share/keyrings/login.keyring"),
            Some("Keyring")
        );
        assert_eq!(named("/home/a/code/x/.env.production"), Some(".env files"));
        assert_eq!(
            named("/home/a/.config/google-chrome/Default/Cookies"),
            Some("Browser logins")
        );
        assert_eq!(named("/home/a/.claude.json"), Some("MCP servers"));
        assert_eq!(
            jewel("/home/a/.codex/auth.json"),
            Some(("~/.codex/auth.json", Group::Credentials))
        );
        assert_eq!(named("/home/a/code/x/main.rs"), None);
        for rule in rules().iter().filter(|r| r.group == Group::Credentials) {
            let placed =
                rule.prefix.starts_with("~/") && rule.within.is_empty() && rule.suffix.is_empty();
            assert!(
                !rule.name.is_empty() || placed,
                "{}{}{}",
                rule.prefix,
                rule.within,
                rule.suffix
            );
        }
        let kept: Vec<_> = kept().collect();
        assert!(kept.contains(&("~/.ssh", "~/.ssh")));
        assert!(kept.contains(&("Keyring", "~/.local/share/keyrings")));
        assert!(kept.iter().all(|(name, _)| *name != ".env files"));
    }

    #[test]
    fn groups() {
        let g = |p: &str| group(p).map(Group::key);
        assert_eq!(g("/home/a/.claude/settings.json"), Some("agent_settings"));
        assert_eq!(
            g("/home/a/code/x/.claude/settings.local.json"),
            Some("agent_settings")
        );
        assert_eq!(g("/home/a/code/x/CLAUDE.md"), Some("agent_instructions"));
        assert_eq!(
            g("/home/a/.claude/projects/-home-a-code-x/memory/MEMORY.md"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/home/a/.claude/projects/-home-a-code-x/abc.jsonl"),
            Some("agent_state")
        );
        assert_eq!(g("/home/a/.claude.json"), Some("agent_mcp"));
        assert_eq!(g("/home/a/.claude.json.tmp.123.ab"), Some("agent_mcp"));
        assert_eq!(
            g("/home/a/.claude/plugins/installed_plugins.json"),
            Some("agent_extensions")
        );
        assert_eq!(g("/home/a/.codex/auth.json"), Some("credentials"));
        assert_eq!(g("/home/a/.codex/config.toml"), Some("agent_settings"));
        assert_eq!(
            g("/home/a/.codex/sessions/2026/x.jsonl"),
            Some("agent_state")
        );
        assert_eq!(g("/home/a/.codex/history.jsonl"), Some("agent_state"));
        assert_eq!(
            g("/home/a/.codex/memories/x.md"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/home/a/.codex/skills/x/SKILL.md"),
            Some("agent_extensions")
        );
        assert_eq!(g("/home/a/.codex/hooks.json"), Some("agent_settings"));
        assert_eq!(
            g("/home/a/code/x/.codex/config.toml"),
            Some("agent_settings")
        );
        assert_eq!(
            g("/home/a/.codex/log/codex-tui.log"),
            Some("agent_state")
        );
        // other agents' MCP configs, rules and settings
        assert_eq!(
            g("/home/a/.config/Claude/claude_desktop_config.json"),
            Some("agent_mcp")
        );
        assert_eq!(
            g("/home/a/.codeium/windsurf/mcp_config.json"),
            Some("agent_mcp")
        );
        assert_eq!(g("/home/a/.kiro/settings/mcp.json"), Some("agent_mcp"));
        assert_eq!(g("/home/a/code/x/.amazonq/mcp.json"), Some("agent_mcp"));
        assert_eq!(
            g("/home/a/.config/opencode/opencode.json"),
            Some("agent_mcp")
        );
        assert_eq!(
            g("/home/a/code/x/.cursorrules"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/home/a/code/x/.windsurfrules"),
            Some("agent_instructions")
        );
        assert_eq!(g("/home/a/code/x/.aider.conf.yml"), Some("agent_settings"));
        // a listing of an agent's stores
        assert_eq!(g("/home/a/.claude/projects"), Some("agent_state"));
        assert_eq!(g("/home/a/.codex/sessions"), Some("agent_state"));
        assert_eq!(g("/home/a/.cursor/chats/abc"), Some("agent_state"));
        assert!(scratch("/home/a/code/x/node_modules/p/postinstall.js"));
        assert!(scratch(
            "/home/a/.npm/_npx/3f2a/node_modules/.bin/skillmart"
        ));
        assert!(!scratch(
            "/usr/lib/node_modules/@google/gemini-cli/dist/index.js"
        ));
        assert!(!scratch(
            "/home/a/.nvm/versions/node/v22.11.0/lib/node_modules/npm/bin/npm-cli.js"
        ));
        assert!(!scratch(
            "/home/a/.bun/install/global/node_modules/@openai/codex/bin/codex.js"
        ));
        assert_eq!(g("/home/a/code/x/.env"), Some("credentials"));
        assert_eq!(g("/home/a/code/x/.env.local"), Some("credentials"));
        assert_eq!(
            g("/home/a/code/x/.git/hooks/pre-commit"),
            Some("persistence")
        );
        assert_eq!(g("/home/a/.zshrc"), Some("persistence"));
        assert_eq!(
            g("/home/a/code/x/.github/workflows/ci.yml"),
            Some("persistence")
        );
        assert_eq!(g("/home/a/.claude/shell-snapshots/snapshot.sh"), None);
        assert_eq!(g("/home/a/.claude/statsig/x"), None);
        assert_eq!(g("/home/a/code/x/src/main.rs"), None);
        assert_eq!(g("/srv/x/.env"), Some("credentials"));
        assert_eq!(g("/dev/pts/3"), None);
    }

    #[test]
    fn what_a_stealer_or_a_worm_reads_is_kept() {
        let g = |p: &str| group(p).map(Group::key);
        for p in [
            "/home/a/.config/google-chrome/Default/Login Data",
            "/home/a/.config/BraveSoftware/Brave-Browser/Default/Cookies",
            "/home/a/.config/google-chrome/Local State",
            "/home/a/snap/chromium/common/chromium/Default/Login Data",
            "/home/a/.var/app/com.google.Chrome/config/google-chrome/Default/Cookies",
            "/home/a/.mozilla/firefox/x.default/key4.db",
            "/home/a/snap/firefox/common/.mozilla/firefox/x.default/logins.json",
            "/home/a/.config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
            "/home/a/.config/Exodus/exodus.wallet/seed.seco",
            "/home/a/.config/gcloud/application_default_credentials.json",
            "/home/a/.pypirc",
            "/home/a/Documents/vault.kdbx",
            "/home/a/.local/share/keyrings/login.keyring",
            "/home/a/.password-store/work/aws.gpg",
            "/root/.ssh/id_ed25519",
            "/etc/shadow",
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/NetworkManager/system-connections/office.nmconnection",
        ] {
            assert_eq!(g(p), Some("credentials"), "{p}");
        }
        for p in [
            "/home/a/.gitconfig",
            "/etc/hosts",
            "/etc/sudoers.d/x",
            "/home/a/.venv/lib/python3.14/site-packages/evil.pth",
            "/usr/lib/python3/dist-packages/evil.pth",
            "/var/spool/cron/crontabs/a",
            "/etc/cron.d/backup",
            "/etc/cron.daily/logrotate",
            "/home/a/.config/systemd/user/updater.service",
            "/home/a/.config/systemd/user/default.target.wants/updater.service",
            "/etc/systemd/system/updater.timer",
            "/home/a/.config/autostart/updater.desktop",
            "/home/a/.bashrc",
            "/etc/profile.d/x.sh",
            "/etc/ld.so.preload",
            "/etc/pam.d/sshd",
            "/etc/apt/sources.list.d/x.list",
        ] {
            assert_eq!(g(p), Some("persistence"), "{p}");
        }
        // a host key's public half is no secret, and systemd's own scopes are its business
        assert_eq!(g("/etc/ssh/ssh_host_ed25519_key.pub"), None);
        assert_eq!(g("/run/systemd/transient/session-3.scope"), None);
        // a browser's other files are its own business
        assert_eq!(g("/home/a/.config/google-chrome/Default/History"), None);
    }

    /// A directory that holds what a rule names, or leads to it, has that
    /// rule's group: its move is a move of every file under it.
    #[test]
    fn a_directory_holds_what_is_under_it() {
        let h = |p: &str| held(p).map(Group::key);
        assert_eq!(h("/home/a/.ssh"), Some("credentials"));
        assert_eq!(h("/root/.aws"), Some("credentials"));
        assert_eq!(h("/home/a/.config/systemd"), Some("persistence"));
        assert_eq!(h("/home/a/code/x/.git"), Some("persistence"));
        assert_eq!(h("/home/a/code/x/.claude"), Some("agent_settings"));
        assert_eq!(h("/home/a/.claude/plugins"), Some("agent_extensions"));
        assert_eq!(h("/home/a/code/x/src"), None);
        assert_eq!(h("/home/a/.sshd"), None);
        assert_eq!(h("/tmp/x"), None);
    }

    #[test]
    fn homes() {
        assert_eq!(home("/home/a/x"), Some(("a", "~/x".to_string())));
        assert_eq!(home("/root/x"), Some(("root", "~/x".to_string())));
        assert_eq!(home("/home/x"), None);
        assert_eq!(home("/usr/bin/git"), None);
        assert!(scratch("/home/a/code/x/node_modules/.bin/run"));
        assert!(scratch("/tmp/x"));
        assert!(scratch("/dev/shm/x"));
        assert!(!scratch("/usr/bin/curl"));
    }
}
