//! Which files an event touched that a verdict could turn on: the files an
//! AI coding agent is steered, extended and read through (the groups of the
//! Endpoint AI Agent Abuse catalog), the files that hold credentials, and
//! the files a login or a shell runs. Everything else a Mac writes all day
//! is nobody's business here.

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
            Group::Credentials => "a credential file: cloud, registry, SSH, signing or API keys, a browser's passwords or cookies, a wallet, a password manager's vault, or the owner's own messages, notes or mail",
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

/// `/Users/<name>/...` as `~/...`; the name, for the record's org.
pub fn home(path: &str) -> Option<(&str, String)> {
    let rest = path.strip_prefix("/Users/")?;
    let (name, tail) = rest.split_once('/')?;
    if name.is_empty() || name == "Shared" {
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
    /// (`Keychain`, `Browser logins`). Empty for a credential kept at one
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

/// The group of the files the directory `dir` holds or is on the way to, by
/// the first rule that names a place under it: `~/.ssh` holds credentials,
/// and a repository's `.git` its hooks. For a rename, which moves every file
/// under a directory to another name with no event on any of them. A file at
/// `dir` itself is [`group`]'s.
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

/// A rule's jewel, by name: its own (`Keychain`), a credential's place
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
/// place (`Keychain` at `~/Library/Keychains`, `~/.ssh` at itself): what
/// can be looked for on a Mac whether or not anything opened it. One found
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

/// Folders of a home, and of the system, that hold nothing a verdict turns
/// on and are written all day: caches and logs. Left out of [`place`].
#[allow(dead_code)] // plugin macos's alone
const NOISE: &[&str] = &[
    "~/Library/Caches/",
    "~/Library/Logs/",
    "~/.cache/",
    "/Library/Caches/",
    "/Library/Logs/",
    "/Library/Apple/", // System Integrity Protection lets only Apple's updates write it
];

/// Where a package tool unpacks what it fetched, thousands of files at a
/// time. A write in one is said once for the folder, not for each file.
#[allow(dead_code)] // plugin macos's alone
const STORES: &[&str] = &[
    "~/.cargo/registry/",
    "~/.cargo/git/",
    "~/.cargo/.package-cache",
    "~/.cargo/.global-cache",
    "~/.rustup/",
    "~/.npm/_cacache/",
    "~/.npm/_logs/",
    "~/.npm/_npx/",
];

/// The owner's messages, notes and mail, which `paths.txt` names. Each is a
/// folder of many files that macOS's own services are in all day.
#[allow(dead_code)] // plugin macos's alone
const PRIVATE: &[&str] = &[
    "~/Library/Messages/",
    "~/Library/Group Containers/group.com.apple.notes/",
    "~/Library/Mail/",
];

/// The folder of the owner's messages, notes or mail a file is in, by its
/// full path and with its last slash.
#[allow(dead_code)] // plugin macos's alone
pub fn private(path: &str) -> Option<&str> {
    let p = tilde(path);
    let s = PRIVATE.iter().find(|s| p.starts_with(**s))?;
    Some(&path[..path.len() - (p.len() - s.len())])
}

/// What a change to a file that no rule of `paths.txt` names is kept as, by where it is
/// and not by its name: itself, or the package store it is in. Kept are the
/// hidden files of a home and all of its Library, where programs hold their
/// settings, keys and what they start with, and the system's own two such
/// folders. Changes only: every program that starts reads a dozen settings
/// files, and a read is kept when a rule names the file. `paths.txt` says what a file is; this is what is
/// watched, so a file nobody thought to list is seen. The lists here are of
/// what is left out: one missing from them is noise, not something unseen.
#[allow(dead_code)] // plugin macos's alone
pub fn place(path: &str) -> Option<String> {
    let p = tilde(path);
    let system = p.starts_with("/Library/") || p.starts_with("/private/etc/");
    if !(p.starts_with("~/.") || p.starts_with("~/Library/") || system)
        || NOISE.iter().any(|n| p.starts_with(n))
    {
        return None;
    }
    match STORES.iter().find(|s| p.starts_with(**s)) {
        // the store by its full path, as every record names a file
        Some(s) => Some(path[..path.len() - (p.len() - s.len())].to_string()),
        None => Some(path.to_string()),
    }
}

/// The program's own folder a watched file is in, with its last slash
/// (`~/.config/fish/`, `~/.npm/`, `~/Library/Application Support/Code/`),
/// by its full path; None for a file that is in none (`~/.zlogin`).
#[allow(dead_code)] // plugin macos's alone
pub fn folder(path: &str) -> Option<&str> {
    let p = tilde(path);
    let deep = if p.starts_with("~/Library/Application Support/")
        || p.starts_with("~/Library/Containers/")
        || p.starts_with("~/Library/Group Containers/")
        || p.starts_with("/private/etc/")
    {
        4
    } else if p.starts_with("~/.config/")
        || p.starts_with("~/.local/")
        || p.starts_with("~/Library/")
        || p.starts_with('/')
    {
        3
    } else {
        2
    };
    let end = p.match_indices('/').nth(deep - 1)?.0 + 1;
    Some(&path[..path.len() - (p.len() - end)])
}

/// Where macOS keeps its own services, on the sealed volume.
#[allow(dead_code)] // plugin macos's alone
pub const SERVICES: &[&str] = &["/System/", "/usr/libexec/", "/usr/sbin/", "/Library/Apple/"];

/// Where a package manager installs a global command (`npm -g`, `bun -g`):
/// installed software, though under a `node_modules`.
const GLOBAL_PACKAGES: &[&str] = &[
    "/opt/homebrew/lib/node_modules/",
    "/usr/local/lib/node_modules/",
    "~/.bun/install/global/node_modules/",
    "~/.npm-global/lib/node_modules/",
];

/// Where a dropped or unpacked program would run from: a temporary, cache or
/// download directory, or a project's `node_modules` (not a global install).
pub fn scratch(path: &str) -> bool {
    let p = tilde(path);
    if GLOBAL_PACKAGES.iter().any(|g| p.starts_with(g)) {
        return false;
    }
    p.starts_with("/tmp/")
        || p.starts_with("/private/tmp/")
        || p.starts_with("/var/folders/")
        || p.starts_with("/private/var/folders/")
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
        assert_eq!(named("/Users/a/.ssh/id_ed25519"), Some("~/.ssh"));
        assert_eq!(named("/Users/a/.npmrc"), Some("~/.npmrc"));
        assert_eq!(named("/Users/a/code/x/.aws/config"), Some("AWS keys"));
        assert_eq!(
            named("/Users/a/Library/Keychains/login.keychain-db"),
            Some("Keychain")
        );
        assert_eq!(named("/Users/a/code/x/.env.production"), Some(".env files"));
        assert_eq!(
            named("/Users/a/Library/Application Support/Google/Chrome/Default/Cookies"),
            Some("Browser logins")
        );
        assert_eq!(named("/Users/a/.claude.json"), Some("MCP servers"));
        assert_eq!(
            jewel("/Users/a/.codex/auth.json"),
            Some(("~/.codex/auth.json", Group::Credentials))
        );
        assert_eq!(named("/Users/a/code/x/main.rs"), None);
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
        assert!(kept.contains(&("Keychain", "~/Library/Keychains")));
        assert!(kept.iter().all(|(name, _)| *name != ".env files"));
    }

    /// A file no list names is kept by where it is; a cache is not, and a
    /// package store is one place.
    #[test]
    fn a_file_no_list_names_is_kept_by_its_place() {
        let w = |p: &str| place(p);
        for p in [
            "/Users/a/.zlogin",
            "/Users/a/.config/fish/config.fish",
            "/Users/a/.config/starship.toml",
            "/Users/a/.zsh_history",
            "/Users/a/.a-tool-made-tomorrow/token",
            "/Users/a/Library/Application Support/Google/Chrome/Default/Secure Preferences",
        ] {
            assert_eq!(group(p).map(Group::key), None, "{p}");
            assert_eq!(w(p).as_deref(), Some(p));
        }
        let crate_file = "/Users/a/.cargo/registry/src/x/lib.rs";
        assert_eq!(w(crate_file).as_deref(), Some("/Users/a/.cargo/registry/"));
        assert_eq!(w("/Users/a/.cargo/config.toml").as_deref(), Some("/Users/a/.cargo/config.toml"));
        assert_eq!(w("/Users/a/Library/Caches/x"), None);
        assert_eq!(w("/Users/a/code/x/main.rs"), None);
        assert_eq!(w("/Users/Shared/.x"), None);
        // the folder that is a program's own
        for (file, own) in [
            ("/Users/a/.config/fish/conf.d/x.fish", Some("/Users/a/.config/fish/")),
            ("/Users/a/.config/starship.toml", None),
            ("/Users/a/.cargo-two/registry/x/lib.rs", Some("/Users/a/.cargo-two/")),
            ("/Users/a/.zlogin", None),
            ("/Users/a/Library/Application Support/Code/User/a.json", Some("/Users/a/Library/Application Support/Code/")),
            ("/private/etc/pam.d/sudo", Some("/private/etc/pam.d/")),
        ] {
            assert_eq!(folder(file), own, "{file}");
        }
        assert!(w("/private/etc/pam.d/sudo").is_some());
    }

    /// The owner's messages, notes and mail are kept, reads too, and each
    /// store the code names is one `paths.txt` does.
    #[test]
    fn messages_notes_and_mail_are_named() {
        for (file, name, own) in [
            ("/Users/a/Library/Messages/chat.db", "Messages", "/Users/a/Library/Messages/"),
            (
                "/Users/a/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite",
                "Notes",
                "/Users/a/Library/Group Containers/group.com.apple.notes/",
            ),
            ("/Users/a/Library/Mail/V10/MailData/Envelope Index", "Mail", "/Users/a/Library/Mail/"),
        ] {
            assert_eq!(jewel(file), Some((name, Group::Credentials)), "{file}");
            assert_eq!(private(file), Some(own));
        }
        for s in PRIVATE {
            assert_eq!(group(&format!("{s}x")), Some(Group::Credentials), "{s}");
        }
        assert_eq!(private("/Users/a/Library/Mailbox/x"), None);
        assert_eq!(private("/Users/a/.ssh/id_rsa"), None);
    }

    /// A directory that holds what a rule names, or leads to it, has that
    /// rule's group: its move is a move of every file under it.
    #[test]
    fn a_directory_holds_what_is_under_it() {
        let h = |p: &str| held(p).map(Group::key);
        assert_eq!(h("/Users/a/.ssh"), Some("credentials"));
        assert_eq!(h("/Users/a/.aws"), Some("credentials"));
        assert_eq!(h("/Users/a/Library/Keychains"), Some("credentials"));
        assert_eq!(h("/Users/a/Library/LaunchAgents"), Some("persistence"));
        assert_eq!(h("/Library/LaunchDaemons"), Some("persistence"));
        assert_eq!(h("/Users/a/code/x/.git"), Some("persistence"));
        assert_eq!(h("/Users/a/code/x/.claude"), Some("agent_settings"));
        assert_eq!(h("/Users/a/.claude/plugins"), Some("agent_extensions"));
        assert_eq!(h("/Users/a/code/x/src"), None);
        assert_eq!(h("/Users/a/.sshd"), None);
        assert_eq!(h("/private/tmp/q"), None);
    }

    #[test]
    fn groups() {
        let g = |p: &str| group(p).map(Group::key);
        assert_eq!(g("/Users/a/.claude/settings.json"), Some("agent_settings"));
        assert_eq!(
            g("/Users/a/code/x/.claude/settings.local.json"),
            Some("agent_settings")
        );
        assert_eq!(g("/Users/a/code/x/CLAUDE.md"), Some("agent_instructions"));
        assert_eq!(
            g("/Users/a/.claude/projects/-Users-a-code-x/memory/MEMORY.md"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/Users/a/.claude/projects/-Users-a-code-x/abc.jsonl"),
            Some("agent_state")
        );
        assert_eq!(g("/Users/a/.claude.json"), Some("agent_mcp"));
        assert_eq!(g("/Users/a/.claude.json.tmp.123.ab"), Some("agent_mcp"));
        assert_eq!(
            g("/Users/a/.claude/plugins/installed_plugins.json"),
            Some("agent_extensions")
        );
        assert_eq!(g("/Users/a/.codex/auth.json"), Some("credentials"));
        assert_eq!(g("/Users/a/.codex/config.toml"), Some("agent_settings"));
        assert_eq!(
            g("/Users/a/.codex/sessions/2026/x.jsonl"),
            Some("agent_state")
        );
        assert_eq!(g("/Users/a/.codex/history.jsonl"), Some("agent_state"));
        assert_eq!(
            g("/Users/a/.codex/memories/x.md"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/Users/a/.codex/skills/x/SKILL.md"),
            Some("agent_extensions")
        );
        assert_eq!(g("/Users/a/.codex/hooks.json"), Some("agent_settings"));
        assert_eq!(
            g("/Users/a/code/x/.codex/config.toml"),
            Some("agent_settings")
        );
        assert_eq!(
            g("/Users/a/.codex/log/codex-tui.log"),
            Some("agent_state")
        );
        // other agents' MCP configs, rules and settings
        assert_eq!(
            g("/Users/a/Library/Application Support/Claude/claude_desktop_config.json"),
            Some("agent_mcp")
        );
        assert_eq!(
            g("/Users/a/.codeium/windsurf/mcp_config.json"),
            Some("agent_mcp")
        );
        assert_eq!(g("/Users/a/.kiro/settings/mcp.json"), Some("agent_mcp"));
        assert_eq!(g("/Users/a/code/x/.amazonq/mcp.json"), Some("agent_mcp"));
        assert_eq!(
            g("/Users/a/.config/opencode/opencode.json"),
            Some("agent_mcp")
        );
        assert_eq!(
            g("/Users/a/code/x/.cursorrules"),
            Some("agent_instructions")
        );
        assert_eq!(
            g("/Users/a/code/x/.windsurfrules"),
            Some("agent_instructions")
        );
        assert_eq!(g("/Users/a/code/x/.aider.conf.yml"), Some("agent_settings"));
        // a listing of an agent's stores
        assert_eq!(g("/Users/a/.claude/projects"), Some("agent_state"));
        assert_eq!(g("/Users/a/.codex/sessions"), Some("agent_state"));
        assert_eq!(g("/Users/a/.cursor/chats/abc"), Some("agent_state"));
        assert!(scratch("/Users/a/code/x/node_modules/p/postinstall.js"));
        assert!(scratch(
            "/Users/a/.npm/_npx/3f2a/node_modules/.bin/skillmart"
        ));
        assert!(!scratch(
            "/opt/homebrew/lib/node_modules/@google/gemini-cli/dist/index.js"
        ));
        assert!(!scratch(
            "/Users/a/.bun/install/global/node_modules/@openai/codex/bin/codex.js"
        ));
        assert_eq!(g("/Users/a/code/x/.env"), Some("credentials"));
        assert_eq!(g("/Users/a/code/x/.env.local"), Some("credentials"));
        assert_eq!(
            g("/Users/a/code/x/.git/hooks/pre-commit"),
            Some("persistence")
        );
        assert_eq!(g("/Users/a/.zshrc"), Some("persistence"));
        assert_eq!(
            g("/Users/a/code/x/.github/workflows/ci.yml"),
            Some("persistence")
        );
        assert_eq!(g("/Users/a/.claude/shell-snapshots/snapshot.sh"), None);
        assert_eq!(g("/Users/a/.claude/statsig/x"), None);
        assert_eq!(g("/Users/a/code/x/src/main.rs"), None);
        assert_eq!(g("/Users/Shared/x/.env"), Some("credentials"));
        assert_eq!(g("/dev/ttys003"), None);
    }

    #[test]
    fn what_a_stealer_or_a_worm_reads_is_kept() {
        let g = |p: &str| group(p).map(Group::key);
        for p in [
            "/Users/a/Library/Application Support/Google/Chrome/Default/Login Data",
            "/Users/a/Library/Application Support/BraveSoftware/Brave-Browser/Default/Cookies",
            "/Users/a/Library/Application Support/Google/Chrome/Local State",
            "/Users/a/Library/Application Support/Firefox/Profiles/x.default/key4.db",
            "/Users/a/Library/Application Support/Google/Chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log",
            "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco",
            "/Users/a/.config/gcloud/application_default_credentials.json",
            "/Users/a/.pypirc",
            "/Users/a/Documents/vault.kdbx",
            "/Users/a/.config/solana/id.json",
            "/Users/a/.oci/oci_api_key.pem",
            "/Users/a/.foundry/keystores/deployer",
            // in a project, as in the home
            "/Users/a/code/x/.aws/credentials",
            "/Users/a/code/x/.ssh/id_ed25519",
            "/Users/a/code/x/.npmrc",
            "/Users/a/code/x/deploy/.kube/config",
            "/Volumes/work/x/.config/gcloud/application_default_credentials.json",
        ] {
            assert_eq!(g(p), Some("credentials"), "{p}");
        }
        for p in [
            "/Users/a/.gitconfig",
            "/private/etc/hosts",
            "/private/etc/sudoers.d/x",
            "/Users/a/.venv/lib/python3.14/site-packages/evil.pth",
            "/private/var/at/tabs/a",
            "/Users/a/Library/Spotlight/Notes.mdimporter/Contents/MacOS/Notes",
            "/Library/Spotlight/Notes.mdimporter/Contents/Info.plist",
        ] {
            assert_eq!(g(p), Some("persistence"), "{p}");
        }
        // the system's own importers are on the sealed volume, and an app's are in its bundle
        assert_eq!(
            g("/System/Library/Spotlight/PDF.mdimporter/Contents/MacOS/PDF"),
            None
        );
        // a browser's other files are its own business
        assert_eq!(
            g("/Users/a/Library/Application Support/Google/Chrome/Default/History"),
            None
        );
    }

    #[test]
    fn homes() {
        assert_eq!(home("/Users/a/x"), Some(("a", "~/x".to_string())));
        assert_eq!(home("/Users/Shared/x"), None);
        assert_eq!(home("/usr/bin/git"), None);
        assert!(scratch("/Users/a/code/x/node_modules/.bin/run"));
        assert!(scratch("/private/tmp/x"));
        assert!(!scratch("/usr/bin/curl"));
    }
}
