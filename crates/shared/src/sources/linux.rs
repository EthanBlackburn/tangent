use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The Linux machine tangent runs on, as packs/linux reads it: what its
/// eBPF sensor sees (every program started, the files of the pack's paths
/// that are opened, written, renamed and removed, and each new connection),
/// with the programs that were already running when it started, and each
/// prompt typed to Claude Code, from its transcripts under `~/.claude`.
/// Tangent reads the sensor's daemon when one is listening; otherwise it
/// starts the sensor itself, as root through `sudo`, which asks for the
/// password once, and stops it when the source stops. Tangent itself runs
/// as you.
#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LinuxConfig {
    /// The sensor's binary. Left out, it is the installed one
    /// ([`crate::sensor::LINUX_INSTALLED`]), which a package puts there as
    /// root's. Named, it is one you built (packs/linux/sensor), relative to
    /// the working directory, and tangent starts yours as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensor: Option<PathBuf>,
}
