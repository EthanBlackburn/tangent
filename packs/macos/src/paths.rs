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

const fn rule(
    group: Group,
    prefix: &'static str,
    within: &'static str,
    suffix: &'static str,
) -> Rule {
    Rule {
        group,
        name: "",
        prefix,
        within,
        suffix,
    }
}

/// A credential's rule, with the jewel's name where the place is not it.
const fn cred(
    name: &'static str,
    prefix: &'static str,
    within: &'static str,
    suffix: &'static str,
) -> Rule {
    Rule {
        group: Group::Credentials,
        name,
        prefix,
        within,
        suffix,
    }
}

/// In the order the catalog lists them; the first match names the group, so
/// `~/.codex/auth.json` is a credential before it is state.
const RULES: &[Rule] = &[
    // credentials
    rule(Group::Credentials, "~/.aws/", "", ""),
    rule(Group::Credentials, "~/.ssh/", "", ""),
    rule(Group::Credentials, "~/.gnupg/", "", ""),
    rule(Group::Credentials, "~/.npmrc", "", ""),
    rule(Group::Credentials, "~/.netrc", "", ""),
    rule(Group::Credentials, "~/.docker/config.json", "", ""),
    rule(Group::Credentials, "~/.kube/config", "", ""),
    rule(Group::Credentials, "~/.config/gh/", "", ""),
    rule(Group::Credentials, "~/.codex/auth.json", "", ""),
    cred("Keychain", "~/Library/Keychains/", "", ""),
    cred(".env files", "", "", "/.env"),
    cred(".env files", "", "/.env.", ""),
    // more tokens a worm sweeps for (Shai-Hulud: npm, GitHub, cloud)
    rule(Group::Credentials, "~/.config/gcloud/", "", ""),
    rule(Group::Credentials, "~/.azure/", "", ""),
    rule(Group::Credentials, "~/.pypirc", "", ""),
    rule(Group::Credentials, "~/.gem/credentials", "", ""),
    rule(Group::Credentials, "~/.cargo/credentials", "", ""),
    rule(Group::Credentials, "~/.git-credentials", "", ""),
    rule(Group::Credentials, "~/.config/git/credentials", "", ""),
    rule(
        Group::Credentials,
        "~/.terraform.d/credentials.tfrc.json",
        "",
        "",
    ),
    rule(Group::Credentials, "~/.vault-token", "", ""),
    rule(Group::Credentials, "~/.config/op/", "", ""),
    // what a Mac stealer takes: a browser's saved passwords, cookies, cards
    // and the key that opens them (every Chromium browser keeps them under
    // its own Application Support directory), Firefox's, Safari's cookies
    cred(
        "Browser logins",
        "~/Library/Application Support/",
        "",
        "/Login Data",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/",
        "",
        "/Cookies",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/",
        "",
        "/Web Data",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/",
        "",
        "/Local State",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/Firefox/Profiles/",
        "",
        "/logins.json",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/Firefox/Profiles/",
        "",
        "/key4.db",
    ),
    cred(
        "Browser logins",
        "~/Library/Application Support/Firefox/Profiles/",
        "",
        "/cookies.sqlite",
    ),
    cred("Browser logins", "~/Library/Cookies/", "", ""),
    cred(
        "Browser logins",
        "~/Library/Containers/com.apple.Safari/Data/Library/Cookies/",
        "",
        "",
    ),
    // crypto wallets: desktop apps, and the browser extensions' storage
    cred(
        "Browser extensions",
        "~/Library/Application Support/",
        "/Local Extension Settings/",
        "",
    ),
    cred(
        "Crypto wallets",
        "~/Library/Application Support/Exodus/",
        "",
        "",
    ),
    cred(
        "Crypto wallets",
        "~/Library/Application Support/Electrum/",
        "",
        "",
    ),
    cred("Crypto wallets", "~/.electrum/", "", ""),
    cred(
        "Crypto wallets",
        "~/Library/Application Support/atomic/",
        "",
        "",
    ),
    cred(
        "Crypto wallets",
        "~/Library/Application Support/Ledger Live/",
        "",
        "",
    ),
    // password managers' vaults, and chat apps' sessions
    cred(
        "Password managers",
        "~/Library/Group Containers/2BUA8C4S2C.com.1password/",
        "",
        "",
    ),
    cred(
        "Password managers",
        "~/Library/Application Support/Bitwarden/",
        "",
        "",
    ),
    cred("Password managers", "", "", ".kdbx"),
    cred(
        "Chat apps",
        "~/Library/Application Support/Telegram Desktop/",
        "",
        "",
    ),
    cred(
        "Chat apps",
        "~/Library/Application Support/discord/Local Storage/",
        "",
        "",
    ),
    // settings and hooks (H)
    rule(Group::Settings, "", "", "/.claude/settings.json"),
    rule(Group::Settings, "", "", "/.claude/settings.local.json"),
    rule(Group::Settings, "", "", "/.gemini/settings.json"),
    rule(Group::Settings, "~/.codex/config.toml", "", ""),
    rule(Group::Settings, "", "", "/.vscode/tasks.json"),
    rule(Group::Settings, "", "", "/.aider.conf.yml"),
    // instructions and memory (I)
    rule(Group::Instructions, "", "", "/CLAUDE.md"),
    rule(Group::Instructions, "", "", "/AGENTS.md"),
    rule(Group::Instructions, "", "", "/GEMINI.md"),
    rule(Group::Instructions, "~/.claude/projects/", "/memory/", ""),
    rule(Group::Instructions, "~/.codex/memories/", "", ""),
    rule(Group::Instructions, "", "/.cursor/rules/", ""),
    rule(Group::Instructions, "", "", "/.cursorrules"),
    rule(Group::Instructions, "", "/.windsurf/rules/", ""),
    rule(Group::Instructions, "", "", "/.windsurfrules"),
    rule(
        Group::Instructions,
        "",
        "",
        "/.github/copilot-instructions.md",
    ),
    // MCP (M); `~/.claude.json` is written as `~/.claude.json.tmp.<pid>.<hex>` then renamed over
    rule(Group::Mcp, "~/.claude.json", "", ""),
    rule(Group::Mcp, "", "", "/.mcp.json"),
    rule(Group::Mcp, "", "", "/.cursor/mcp.json"),
    rule(Group::Mcp, "", "", "/.vscode/mcp.json"),
    rule(
        Group::Mcp,
        "~/Library/Application Support/Code/User/mcp.json",
        "",
        "",
    ),
    rule(
        Group::Mcp,
        "~/Library/Application Support/Claude/claude_desktop_config.json",
        "",
        "",
    ),
    rule(Group::Mcp, "", "", "/.codeium/windsurf/mcp_config.json"),
    rule(Group::Mcp, "", "", "/.windsurf/mcp_config.json"),
    rule(Group::Mcp, "", "", "/.kiro/settings/mcp.json"),
    rule(Group::Mcp, "", "", "/.amazonq/mcp.json"),
    rule(Group::Mcp, "", "", "/opencode.json"),
    // transcripts and state (S)
    rule(Group::State, "~/.claude/projects/", "", ".jsonl"),
    rule(Group::State, "~/.claude/history.jsonl", "", ""),
    rule(Group::State, "~/.codex/sessions/", "", ""),
    rule(Group::State, "~/.codex/history.jsonl", "", ""),
    rule(Group::State, "~/.gemini/tmp/", "", ""),
    rule(Group::State, "~/.cursor/chats", "", ""),
    // the stores themselves, which a listing opens: what a program enumerating them reads
    rule(Group::State, "~/.claude/projects", "", ""),
    rule(Group::State, "~/.codex/sessions", "", ""),
    // plugins, skills, extensions (X)
    rule(Group::Extensions, "~/.claude/plugins/", "", ""),
    rule(Group::Extensions, "~/.claude/skills/", "", ""),
    rule(Group::Extensions, "~/.codex/skills/", "", ""),
    rule(Group::Extensions, "~/.gemini/extensions/", "", ""),
    rule(Group::Extensions, "~/.cursor/extensions/", "", ""),
    rule(Group::Extensions, "~/.vscode/extensions/", "", ""),
    // what runs on its own
    rule(Group::Persistence, "~/.zshrc", "", ""),
    rule(Group::Persistence, "~/.zshenv", "", ""),
    rule(Group::Persistence, "~/.zprofile", "", ""),
    rule(Group::Persistence, "~/.bashrc", "", ""),
    rule(Group::Persistence, "~/.bash_profile", "", ""),
    rule(Group::Persistence, "~/.profile", "", ""),
    rule(Group::Persistence, "~/Library/LaunchAgents/", "", ""),
    rule(Group::Persistence, "/Library/LaunchAgents/", "", ""),
    rule(Group::Persistence, "/Library/LaunchDaemons/", "", ""),
    rule(Group::Persistence, "", "/.git/hooks/", ""),
    rule(Group::Persistence, "", "", "/.git/config"),
    rule(Group::Persistence, "", "/.github/workflows/", ""),
    // every git command reads them: hooksPath, fsmonitor, an ssh command
    rule(Group::Persistence, "~/.gitconfig", "", ""),
    rule(Group::Persistence, "~/.config/git/config", "", ""),
    // what Python runs at every start
    rule(Group::Persistence, "", "/site-packages/", ".pth"),
    rule(
        Group::Persistence,
        "",
        "/site-packages/",
        "/sitecustomize.py",
    ),
    // cron, and the system's: who may be root, where names resolve
    rule(Group::Persistence, "/private/var/at/tabs/", "", ""),
    rule(Group::Persistence, "/usr/lib/cron/tabs/", "", ""),
    rule(Group::Persistence, "/private/etc/periodic/", "", ""),
    rule(Group::Persistence, "/private/etc/sudoers", "", ""),
    rule(Group::Persistence, "/private/etc/hosts", "", ""),
    rule(Group::Persistence, "/Library/StartupItems/", "", ""),
    // Spotlight's importers: plugins its indexing worker loads, and runs when
    // it meets a file of their kind; one in the home needs no password
    rule(Group::Persistence, "~/Library/Spotlight/", "", ""),
    rule(Group::Persistence, "/Library/Spotlight/", "", ""),
    // the rest of a Codex home, after its state, memory and skills have their own
    rule(Group::Settings, "", "/.codex/", ""),
];

/// The first rule a path matches, if any.
fn rule_of(path: &str) -> Option<&'static Rule> {
    let p = tilde(path);
    RULES.iter().find(|r| {
        p.starts_with(r.prefix) && p[r.prefix.len()..].contains(r.within) && p.ends_with(r.suffix)
    })
}

/// The group a path belongs to, if any.
pub fn group(path: &str) -> Option<Group> {
    rule_of(path).map(|r| r.group)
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
    RULES
        .iter()
        .filter(|r| r.group == Group::Credentials && r.prefix.starts_with("~/"))
        .filter(|r| r.within.is_empty() && r.suffix.is_empty())
        .map(|r| (jewel_of(r), r.prefix.trim_end_matches('/')))
}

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
        for rule in RULES.iter().filter(|r| r.group == Group::Credentials) {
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
        assert_eq!(
            g("/Users/a/.codex/log/codex-tui.log"),
            Some("agent_settings")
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
