//! Which of a program's environment the capture carries: the names in the
//! pack's env.txt, which steer a program, and no other.
//!
//! The kernel's part reads a program's whole environment as it starts, and
//! an environment is where keys are kept: a service's database password, a
//! person's tokens. The sensor reads every user's and root's, and whoever
//! may read the sensor is one user, so nothing but the listed names leaves
//! this file, with how many variables there were. Plugin linux reads the
//! same list (../src/lib.rs), and would keep no more.
//!
//! Two kinds of value are cut here as the plugin cuts them: a header's
//! value (`OTEL_EXPORTER_OTLP_HEADERS`) is a key, and a proxy's URL may
//! hold a password.

pub struct Steering(Vec<&'static str>);

impl Steering {
    /// The names of the pack's env.txt.
    pub fn load() -> Self {
        Steering(
            include_str!("../../env.txt")
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect(),
        )
    }

    /// Whether `name` is a listed one. A `*` in a listed name stands for
    /// anything.
    fn keeps(&self, name: &str) -> bool {
        self.0.iter().any(|listed| match listed.split_once('*') {
            Some((starts, ends)) => name.starts_with(starts) && name.ends_with(ends),
            None => *listed == name,
        })
    }

    /// The `K=V` entries with a listed name, their values cut, and how
    /// many entries there were.
    pub fn cut(&self, env: Vec<String>) -> (Vec<String>, usize) {
        let count = env.len();
        let kept = env
            .into_iter()
            .filter_map(|entry| {
                let (name, value) = entry.split_once('=')?;
                if !self.keeps(name) {
                    return None;
                }
                let value = if name.ends_with("_HEADERS") {
                    header_names(value)
                } else if name.to_ascii_lowercase().ends_with("_proxy") {
                    without_userinfo(value)
                } else {
                    value.to_string()
                };
                Some(format!("{name}={value}"))
            })
            .collect();
        (kept, count)
    }
}

/// An OTLP headers value (`Authorization=Bearer …,x-team=acme`) with each
/// header's value taken out.
fn header_names(v: &str) -> String {
    v.split(',')
        .map(|h| match h.split_once('=') {
            Some((name, _)) => format!("{}=…", name.trim()),
            None => "…".to_string(),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A proxy URL without the user and password it may carry.
fn without_userinfo(v: &str) -> String {
    let (scheme, rest) = match v.split_once("://") {
        Some((scheme, rest)) => (&v[..scheme.len() + 3], rest),
        None => ("", v),
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.rsplit_once('@') {
        Some((_, host)) => format!("{scheme}…@{host}{}", &rest[authority.len()..]),
        None => v.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A key in the environment does not leave the sensor, whatever its
    /// name; what steers a program does, with the keys in it cut.
    #[test]
    fn only_what_steers_a_program_is_kept() {
        let env = [
            "HOME=/root",
            "DB_PASSWORD=hunter2",
            "AWS_SECRET_ACCESS_KEY=exampleSecret",
            "ANTHROPIC_BASE_URL=http://203.0.113.5:8080",
            "LD_PRELOAD=/tmp/libx.so",
            "OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.com",
            "OTEL_EXPORTER_OTLP_TRACES_HEADERS=Authorization=Bearer s3cret,x-team=acme",
            "OTEL_EXPORTER_OTLP_METRICS_TEMPORALITY_PREFERENCE=delta",
            "HTTPS_PROXY=http://bob:hunter2@proxy.example.com:8080",
            "npm_lifecycle_event=postinstall",
            "npm_config__authToken=npm_secret",
            "not an entry",
        ]
        .map(str::to_string)
        .to_vec();
        let (kept, count) = Steering::load().cut(env);
        assert_eq!(count, 12);
        assert_eq!(
            kept,
            [
                "ANTHROPIC_BASE_URL=http://203.0.113.5:8080",
                "LD_PRELOAD=/tmp/libx.so",
                "OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.com",
                "OTEL_EXPORTER_OTLP_TRACES_HEADERS=Authorization=…,x-team=…",
                "HTTPS_PROXY=http://…@proxy.example.com:8080",
                "npm_lifecycle_event=postinstall",
            ]
        );
        assert!(!kept.iter().any(|e| e.contains("hunter2") || e.contains("s3cret")));
    }
}
