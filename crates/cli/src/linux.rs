//! `tangent init linux`: the pipeline that watches this Linux machine,
//! whole, in tangent.yaml, with what the two models are told and what each
//! known program is expected to do beside it (judge.md, judge.schema.json,
//! review.md, profiles.yaml). It is packs/linux, packs/judge and
//! examples/linux written out as one file, as [`crate::mac`] is for a Mac.
//!
//! There is nothing to choose. A model on this machine judges and reviews,
//! Tangent Qwen3.6 REAP on a server tangent starts, and nothing the sensor
//! reads leaves the machine.

use std::path::Path;

use anyhow::{bail, Context, Result};
use tangent_shared::packs;

use crate::init::{self, Server, INKLING};
use crate::{fetch, local};

/// tangent.yaml with the model's settings left out: `{{name}}` where each
/// goes.
const CONFIG: &str = include_str!("init-linux.yaml");

/// The files written beside tangent.yaml, as packs/linux has them: the
/// file's name, and its path under packs/.
const BESIDE: &[(&str, &str)] = &[
    ("judge.md", "linux/judge.md"),
    ("judge.schema.json", "linux/judge.schema.json"),
    ("review.md", "linux/review.md"),
    ("profiles.yaml", "linux/profiles.yaml"),
];

/// Who judges and reviews, and where, as the file says it.
const LABEL: &str =
    "Tangent Qwen3.6 REAP judges and reviews on this machine, on a server tangent starts (Magnitude)";

/// Where the records go to be judged, as the file and init say it.
pub const RECORDS: &str = "stay on this machine: the model that judges them runs here";

/// What the judge is asked with, under `inference.judge`.
const JUDGE: &str = r#"    max_tokens: 1200             # an answer: what the session did, why it is marked, and its account so far
    temperature: 0.7
    extra:
      top_p: 0.95
      reasoning_effort: none       # no thinking: the reply is the answer"#;

/// The judge's `batch_bytes`, and what the file says of it.
const BATCH: &str =
    "32000           # a request past this is split: what the model reads well at once";

/// Who judges, in a few words, for where there is room for few: `tangent
/// status`. Where the model runs, and the model.
pub const BRIEF: (&str, &str) = ("This machine", "Tangent Qwen3.6 REAP");

/// What the kernel must have for the sensor: its own types, to fit the
/// sensor's programs to.
const BTF: &str = "/sys/kernel/btf/vmlinux";

/// The pipeline that watches this machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Linux {
    /// Whether the file is tangent's own, which `tangent watch` writes
    /// again at each start, and not one init leaves to be edited.
    watched: bool,
}

impl Linux {
    pub fn new() -> Self {
        Self::default()
    }

    /// This pipeline for `tangent watch`, which keeps the file itself.
    pub fn watched(mut self) -> Self {
        self.watched = true;
        self
    }

    /// The file's first lines: what it watches, who judges, how to run it
    /// and where the answers go.
    fn header(&self) -> String {
        let mut header = String::from(match self.watched {
            false => "# tangent.yaml, written by `tangent init linux`.\n#\n",
            true => {
                "# tangent.yaml, written by the watch `tangent up` starts, each time it starts: an edit\n\
                 # here is lost. `tangent init linux` writes one to keep.\n#\n"
            }
        });
        header.push_str(
            "#   watches  this machine: what each program runs, opens and connects to, and what you ask Claude Code\n",
        );
        header.push_str(&format!("#   models   {LABEL}\n"));
        header.push_str(&format!("#   records  {RECORDS}\n"));
        if !self.watched {
            header.push_str("#\n#   tangent watch --config tangent.yaml\n");
        }
        header.push_str(
            "#\n# What the judge marked is in alerts.ndjson, each alert with its review in\n\
             # reviews.ndjson (those are the ones to read), and every verdict in\n\
             # verdicts.ndjson.\n#",
        );
        header
    }

    /// tangent.yaml for this machine.
    pub fn config(&self) -> String {
        let entries = init::placed(&format!("  inkling:\n{INKLING}"), &init::cache());
        [
            ("{{header}}", self.header()),
            ("{{models}}", entries.trim_end().to_string()),
            (
                "{{judge_entry}}",
                format!("{:<22}# its model, under `models`", "inkling"),
            ),
            ("{{reviewer_entry}}", "inkling".to_string()),
            ("{{batch_bytes}}", BATCH.to_string()),
            ("{{judge}}", JUDGE.to_string()),
        ]
        .into_iter()
        .fold(CONFIG.to_string(), |config, (place, part)| {
            config.replace(place, &part)
        })
    }

    /// Every file init writes, by name, with its text.
    pub fn files(&self) -> Vec<(&'static str, String)> {
        let mut files = vec![("tangent.yaml", self.config())];
        for (name, pack_file) in BESIDE {
            let (_, text) = packs::FILES
                .iter()
                .find(|(f, _)| f == pack_file)
                .expect("the linux pack's files are built in");
            files.push((name, (*text).to_string()));
        }
        files
    }
}

/// Whether this machine is one the pipeline can watch: Linux, with a kernel
/// the sensor's programs can be fitted to, and the memory for the model. It
/// is asked before anything is written or downloaded.
pub fn runs_here() -> Result<()> {
    if !cfg!(target_os = "linux") {
        bail!("this watches a Linux machine, with a sensor in its kernel, and this machine is not one");
    }
    if !Path::new(BTF).exists() {
        bail!(
            "this kernel does not describe its own types ({BTF} is missing: it is built without BTF), \
             and the sensor's programs are fitted to them, so tangent cannot watch it"
        );
    }
    if let Some(why) = init::no_inkling() {
        bail!("{why}, so tangent cannot watch it");
    }
    Ok(())
}

/// What only the person at the machine can do, as lines to print.
pub const BY_HAND: &str = "It asks for your password once: sudo starts the sensor as root, unless `tangent up` has had root\n\
start it for you.";

/// `tangent init linux` in `dir`: the files, and the plugins the config
/// names, fetched and checked. A fetch that fails takes the files with it,
/// so what is left loads or is nothing.
pub async fn run(dir: &Path) -> Result<()> {
    let linux = Linux::new();
    runs_here()?;
    let written = init::write(dir, &linux.files())?;
    let config = dir.join("tangent.yaml");
    if let Err(e) = fetch::missing(&config.canonicalize().unwrap_or(config)).await {
        init::remove(&written);
        return Err(e.context("a plugin could not be fetched, so nothing is written"));
    }

    // The model and what serves it, when it is not here yet.
    let mut fetched = Ok(());
    let root = local::root()?;
    let missing = local::missing(&root);
    if !missing.nothing() && init::ask_to_fetch(&missing, &root) {
        fetched = local::fetch(&root).await;
    }

    let wrote: Vec<String> = written
        .iter()
        .filter_map(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    println!("\nWrote {}.", wrote.join(", "));
    println!("\n{LABEL}.");
    println!("Your records {RECORDS}.");
    println!("\n{}", init::local_needs(Server::Magnitude).join("\n"));
    println!("\nThen:\n  tangent watch --config tangent.yaml\n\n{BY_HAND}");
    fetched.context(
        "the config is written, and the model is not all here: `tangent model fetch` goes on where this stopped",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::tests::{settings, shape};
    use tangent_shared::Config;

    /// The files, in a directory of their own, and the config as it loads.
    fn written(linux: &Linux) -> (tempfile::TempDir, Config) {
        let dir = tempfile::tempdir().unwrap();
        init::write(dir.path(), &linux.files()).unwrap();
        let cfg = Config::load(&dir.path().join("tangent.yaml"))
            .unwrap_or_else(|e| panic!("{linux:?}: {e:#}"))
            .config;
        cfg.validate()
            .unwrap_or_else(|e| panic!("{linux:?}: {e:#}"));
        (dir, cfg)
    }

    /// Kept or watched: the config loads, passes what `tangent watch`
    /// checks, warns of nothing in its wiring, leaves no place unfilled, and
    /// says where the records go.
    #[test]
    fn the_pipeline_loads_kept_or_watched() {
        for linux in [Linux::new(), Linux::new().watched()] {
            let (_dir, cfg) = written(&linux);
            assert_eq!(cfg.warnings(), Vec::<String>::new(), "{linux:?}");
            let config = linux.config();
            assert!(!config.contains("{{"), "{linux:?}:\n{config}");
            assert!(!config.contains("\n\n\n"), "{linux:?}: a part left a gap");
            assert_eq!(cfg.runtime.workers, 1, "a process's events stay in order");
            assert_eq!(cfg.inference.len(), 2, "{linux:?}");
            assert!(
                config.contains(&format!("#   records  {RECORDS}\n")),
                "{linux:?}"
            );
            assert_eq!(
                config.contains("written by the watch `tangent up` starts"),
                linux.watched,
                "{linux:?}"
            );
            assert_eq!(config.contains("tangent watch --config"), !linux.watched);
        }
    }

    /// Both nodes name the one entry tangent starts, on this machine, so no
    /// record leaves it.
    #[test]
    fn the_model_on_this_machine_judges_and_reviews() {
        let (_dir, here) = written(&Linux::new());
        assert_eq!(here.models.len(), 1);
        let inkling = &here.models["inkling"];
        assert!(inkling.serve.is_some());
        assert!(inkling
            .url
            .as_deref()
            .unwrap()
            .starts_with("http://127.0.0.1:"));
        assert_eq!(&*here.inference["judge"].model, "inkling");
        assert_eq!(&*here.inference["reviewer"].model, "inkling");
        assert!(
            here.inference["judge"].max_tokens >= 1200,
            "a session's verdict is longer than a record's"
        );
    }

    /// The file is what the packs say: the config it writes loads to the
    /// same settings as one that includes packs/linux's four files, wired as
    /// examples/linux wires them. Only the models differ, which the packs
    /// take from a server of yours, and what the judge is asked with, which
    /// is the model's.
    #[test]
    fn the_config_is_what_the_packs_say() {
        let (_dir, ours) = written(&Linux::new());
        let theirs = r#"include: [pack:linux, pack:linux/judge, pack:linux/lake, pack:linux/review]
sources:
  host: { type: linux }
plugins:
  linux: { inputs: [host] }
  linux_sessions: { inputs: [linux] }
  linux_verdicts: { inputs: [judge] }
  linux_review: { inputs: [linux_verdicts] }
inference:
  judge: { inputs: [linux_sessions] }
sinks:
  lake: { inputs: [linux] }
  alerts: { inputs: [flagged, linux_verdicts] }
  reviews: { inputs: [linux_review], type: file, path: reviews.ndjson, compression: { type: none } }
enrichment_tables:
  geo: { type: mmdb, path: data/GeoLite2-Country.mmdb }
  asn: { type: mmdb, path: data/GeoLite2-ASN.mmdb }
  networks: { type: cidr, path: data/networks.csv }
"#;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tangent.yaml");
        std::fs::write(&path, theirs).unwrap();
        let theirs = Config::load(&path).unwrap().config;
        theirs.validate().unwrap();

        let (mut ours, mut theirs) = (shape(&ours), shape(&theirs));
        for value in [&mut ours, &mut theirs] {
            let value = value.as_mapping_mut().unwrap();
            // who serves the models, and what the judge is asked with
            value.remove("models");
            for node in ["judge", "reviewer"] {
                let node = value["inference"][node].as_mapping_mut().unwrap();
                node.remove("model");
            }
            let judge = value["inference"]["judge"].as_mapping_mut().unwrap();
            judge.remove("max_tokens");
            judge.remove("batch_bytes");
            judge.remove("extra");
            // how this model is asked, which the pack leaves to whoever names the model
            value["inference"]["reviewer"]
                .as_mapping_mut()
                .unwrap()
                .remove("extra");
            // where a file is, which is not what it holds
            value.remove("enrichment_tables");
            let plugins = value["plugins"].as_mapping_mut().unwrap();
            // the judge pack's history of each actor, which nothing here feeds
            plugins.remove("baseline_builder");
            plugins.remove("baseline_renderer");
            for plugin in plugins.values_mut() {
                let plugin = plugin.as_mapping_mut().unwrap();
                plugin.remove("path");
                plugin.remove("tests");
            }
        }
        let (mut written, mut included) = (Vec::new(), Vec::new());
        settings(&ours, "", &mut written);
        settings(&theirs, "", &mut included);
        let only = |a: &[String], b: &[String]| -> Vec<String> {
            a.iter().filter(|line| !b.contains(line)).cloned().collect()
        };
        assert_eq!(
            (only(&written, &included), only(&included, &written)),
            (Vec::new(), Vec::new()),
            "settings only init writes, and only the packs have"
        );
        assert!(written.len() > 150, "{} settings", written.len());
    }

    /// The files beside the config are the pack's own.
    #[test]
    fn the_briefs_and_the_profiles_are_the_packs() {
        let files = Linux::new().files();
        let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "tangent.yaml",
                "judge.md",
                "judge.schema.json",
                "review.md",
                "profiles.yaml"
            ]
        );
        assert!(files.iter().all(|(_, text)| !text.is_empty()));
    }
}
