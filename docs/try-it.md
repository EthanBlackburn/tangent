# Try it

`tangent init cloud` writes the whole pipeline for your cloud and SaaS audit logs to `tangent.yaml`: what you watch, and the models that judge it.

To watch without a config to keep, [`tangent watch cloud`](#tangent-watch-cloud-both-steps-in-one) does steps 2 and 3 in one command.

1. Install tangent:

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/EthanBlackburn/tangent/releases/latest/download/tangent-cli-installer.sh | sh
```

2. Write the config, in an empty directory:

```bash
tangent init cloud --sources cloudtrail,github --provider anthropic
```

`--sources` is what to watch, one or more of:

| `--sources` | reads | it needs |
|---|---|---|
| `cloudtrail` | AWS: CloudTrail | an AWS profile that can read CloudTrail (`cloudtrail:LookupEvents`): `$AWS_PROFILE`, or `default` |
| `github` | GitHub: an organization's audit log | `GITHUB_ORG`, and `GITHUB_TOKEN` with `read:audit_log` |
| `okta` | Okta: the System Log | `OKTA_ORG_URL`, `OKTA_API_TOKEN` |
| `google_workspace` | Google Workspace: login, token, Drive and admin activity | `GOOGLE_APPLICATION_CREDENTIALS`, a service account's key file with domain-wide delegation, and `GOOGLE_ADMIN_EMAIL`, the admin it acts as |
| `supabase` | Supabase: a project's Auth log | `SUPABASE_PROJECT_REF`, `SUPABASE_ACCESS_TOKEN` |

Without it, init writes the pipeline with no source yet.

Two models read the records: one judges every record and flags freely, and the other reviews each actor's alerts, with the records to query, and clears what turns out to be ordinary work. You say who serves them, since every record is sent there to be judged: `--provider`, or `--local` for a model on this machine. Init picks neither for you. With no flag it writes nothing, and lists the command for each provider with whether its key is in your environment already:

```
$ tangent init cloud --sources okta
Error: say who judges your records. A hosted provider is sent every one:

  tangent init cloud --sources okta --provider openai       (OPENAI_API_KEY is set)
  tangent init cloud --sources okta --provider anthropic    (needs ANTHROPIC_API_KEY)
  tangent init cloud --sources okta --provider bedrock      (AWS_PROFILE is not set: your AWS profile `default`)
  tangent init cloud --sources okta --provider openrouter   (needs OPENROUTER_API_KEY)
  tangent init cloud --sources okta --local                 (Tangent Qwen3.6 REAP on this Mac: no record leaves it)
```

`--provider` alone is the pair measured with that provider, in the table below. `--model` with it names other models, each by the exact name the provider takes. One name judges and reviews, and two with a comma are the judge's, then the reviewer's:

```bash
tangent init cloud --sources okta --provider openrouter
tangent init cloud --sources okta --provider openai --model gpt-6-luna,gpt-6.1-terra
```

Each provider's settings were measured with the models below, over the logs [tangent-eval](https://github.com/EthanBlackburn/tangent-eval) builds: 71 attacks, and 5,304 ordinary records a model reads.

| `--provider` | its pair: judge, then reviewer, and their names for `--model` | attacks caught, of 71 | ordinary records flagged after review, of 5,304 | it needs |
|---|---|---|---|---|
| `anthropic` | Claude Haiku 5.5, Claude Sonnet 5, through Anthropic's API: `claude-haiku-5-5,claude-sonnet-5` | 70 (one run, Sonnet 5.5 reviewing) | 40 | `ANTHROPIC_API_KEY` |
| `bedrock` | the same two on Amazon Bedrock: `us.anthropic.claude-haiku-5-5,us.anthropic.claude-sonnet-5` | | | an AWS profile with Bedrock access to both models in every US region: the models are called in us-west-2, and their `us.` profiles may serve a call from another |
| `openrouter` | DeepSeek V4 Flash, open weights, as both, through OpenRouter: `deepseek/deepseek-v4-flash-0731` | 71 (two runs) | 10 to 13 | `OPENROUTER_API_KEY` |
| `openai` | GPT-6 Luna, GPT-6.1 Terra, through OpenAI's API: `gpt-6-luna,gpt-6.1-terra` | 71 (one run) | 20 | `OPENAI_API_KEY` |

`--local` is a model on this machine, and no record leaves it:

```bash
tangent init cloud --sources okta --local                         # Tangent Qwen3.6 REAP, on a server tangent starts
tangent init cloud --sources okta --local --model glm-4.7-flash   # a model server of your own
```

| `--local` | the model | measured | it needs |
|---|---|---|---|
| alone | Tangent Qwen3.6 REAP, open weights, judges and reviews, on Magnitude. `tangent watch` starts the server, waits until it answers and stops it after | not on the cloud corpus above; measured on macOS recordings | a Mac with an M1 or later and 16 GB of memory (on another machine `--local` stops and says so, before anything is downloaded). A Magnitude of tangent's own and the model (6.5 GB) are downloaded into tangent's cache, each checked, apart from any Magnitude of yours: init offers to, and `tangent model fetch` does it later |
| with `--model` | the model a server you run gives at `http://localhost:8080/v1` (llama-server, mlx_lm.server, Ollama, vLLM), by the name it gives it | not measured | the server running before tangent |

The corpus is one made-up company, and 36 of its attacks are cases the judge's brief was written against: it says nothing of how much a model flags on your logs.

Init writes over nothing, so the flags are for a new file. [Editing tangent.yaml by hand](config.md) is how to change one already written: to add a source, or change who serves the models.

Init then fetches the plugins the config names, checks each against the attestation of its build, and writes four files:

| | |
|---|---|
| `tangent.yaml` | the pipeline: every source, plugin, model and sink with its settings, each node naming the nodes it reads from as `inputs` and each model's node the model it asks |
| `judge.md`, `judge.schema.json` | what the judge is told, and the shape its answer is held to |
| `review.md` | what the reviewer is told |

Nothing else is kept anywhere: what the files say is what runs, and they are yours to edit. Init writes over nothing, and when a plugin cannot be fetched or checked it writes nothing.

3. Run it. Init prints the command for what you chose:

```bash
tangent replay --config tangent.yaml --from 1d   # the last day of CloudTrail
tangent watch --config tangent.yaml                # the other sources, from an hour back and as it happens
```

Replay reads a past range of CloudTrail from the account's Event history, up to 90 days back, and no other source. `tangent watch` reads the others as they happen, and CloudTrail too once `queue_url` in tangent.yaml names the SQS queue your trail's bucket notifies.

The models' calls are billed to your model account: replay prints about how many records the range holds before it judges any, and Ctrl-C stops it. The reference manual's [Volume and cost](reference.md#volume-and-cost) prices a day.

What the judge flagged is in alerts.ndjson and every verdict in verdicts.ndjson. Each alert is in reviews.ndjson too, with `review`: a verdict (`malicious`, `benign` or `unresolved`), an explanation and what to check first; those are the ones to read. Tangent warns that four enrichment files are missing and runs without them; tangent.yaml says where they come from.

## `tangent watch cloud`: both steps in one

```bash
tangent watch cloud --sources okta,github --provider anthropic
```

It takes init's flags, and runs the pipeline init would write for them, leaving no file where you are. The config goes to tangent's own directory, `~/.local/share/tangent/cloud` (under `$XDG_DATA_HOME` when that is set), written again at each start, and tangent runs there: the alerts, their reviews, the lake and each actor's history are kept there too, and the next start goes on from them. It prints where they are.

While it runs, the terminal shows what it finds: each alert as the judge marks it (`#1`, `#2`, ... with a short summary while the reviewer works on it), an actor's alerts that wait for one review as one line and one number, with their count, each settled review (`cleared`, `MALICIOUS`, `ALERT`, or `REVIEW FAILED` tied back to `#1`, `#2`, ...), and each minute a quiet `checked` count with how many alerts are still in review. Runtime logs go to `watch.log` in the pipeline's directory (only errors reach stderr; set `RUST_LOG=info` for verbose terminal logs). A model wrote the alert text after reading whatever an attacker put in a record, so control characters are taken out of it before it is printed.

On a Mac, a review that upholds its alert is a notification too: `malicious` with a sound, `unresolved` without one, and a click on it shows the explanation and what to check. A Mac's review also asks whether the session was your doing, with three buttons, and keeps the answer in `feedback.ndjson` beside the reviews. A review that clears its alert is not a notification, and neither is the judge's flag before its review. macOS asks once whether Tangent may show notifications, and they come from tangent's signed app, which `watch` fetches once per version. `--no-notify` shows none, and over ssh there are none.

```
#1  03:09Z  flagged  okta  ana@acme.example  a sign-in from a Tor exit  (reviewing)

#1  MALICIOUS  ana@acme.example (3 alerts)
    ...
    check: ...
checked 41 activities · 1 flagged
```

It starts only with what it needs. A variable from the table above that is not set stops it, with the list, where `tangent watch --config` would leave the source idle. With `--local` it downloads the model first, after asking. One `watch cloud` runs at a time.

It reads each source as it happens, from an hour back. CloudTrail is among them only when `CLOUDTRAIL_QUEUE_URL` holds its trail's queue; its last day is step 3's replay, on a config of your own.

To change more than the flags do, `tangent init cloud` with the same flags writes the same pipeline for you to edit.

## This Mac: `tangent up`

`tangent up` belongs to Tangent.app, which the [README](/README.md#quickstart) installs, and the `tangent` it runs with is the one inside the app.

```bash
tangent up              # with a Tangent icon in the menu bar
tangent up --headless   # without one
```

It watches the Mac it runs on, in the background: what each program runs, opens and connects to, and what you ask Claude Code, a session (a terminal tab, an app, an agent) at a time. It goes on through a closed terminal, sleep and a restart, until `tangent down`. There is nothing to choose but who judges:

| | judges and reviews | where your records go | it needs |
|---|---|---|---|
| alone, or `--local` | Tangent Qwen3.6 REAP, on a server tangent starts | nowhere: the model runs on this Mac | a Mac with an M1 or later and 16 GB of memory. The model (6.5 GB) is downloaded first, after asking. On another Mac the first `tangent up` starts Tangent's sensor and menu bar icon and opens its window on Models & Keys, with the providers in it, for you to choose one, and remembers the choice (with `--headless` it lists the commands instead): it does not send your records to a hosted model unasked |
| `--provider anthropic` | Claude Haiku 5.5 judges, Claude Sonnet 5 reviews, through Anthropic's API | each session's summary is sent there, with its command lines, its paths and your prompts; a review sends the records it queries and the files it reads | `ANTHROPIC_API_KEY` |
| `--provider bedrock` | the same two on Amazon Bedrock | the same, to Bedrock | an AWS profile with Bedrock access to both models in the US regions (`AWS_PROFILE`, or `default`) |
| `--provider openai` | GPT-6 Luna judges, GPT-6.1 Terra reviews, through OpenAI's API. Not measured on the recorded Mac attacks | the same, to OpenAI | `OPENAI_API_KEY` |
| `--provider openrouter` | DeepSeek V4 Flash, open weights, judges and reviews, through OpenRouter. Not measured on the recorded Mac attacks | the same, to OpenRouter | `OPENROUTER_API_KEY` |

Tangent Qwen3.6 REAP is a REAP-pruned (`256 -> 64` experts/layer) and multi-task LoRA-healed `Qwen3.6-35B-A3B` (`Q4_K_M`, 6.5 GB) trained on real macOS Endpoint Security recordings for both JSON judging and multi-turn DataFusion SQL review. Claude Haiku 5.5 with Claude Sonnet 5.5 is the hosted pair measured on [tangent-eval](https://github.com/EthanBlackburn/tangent-eval/tree/main/macos); Sonnet 5 reviews now. OpenAI's and OpenRouter's models are each provider's cloud pair, asked with the room a session's verdict takes, and have not been run on those attacks.

Two things are yours to do, once:

- **Tangent's switch under Login Items,** in the System Settings pane `tangent up` opens. It lets the sensor, which runs as root, and the watch run in the background. macOS asks for your password.
- **Full Disk Access** for Tangent.app, in the System Settings pane `tangent up` opens next. macOS asks for your password again. Watching starts within seconds of the grant.

The sensor, which reads what each program does, is inside Tangent.app, which tangent's team signed and Apple notarized. macOS starts it from there.

It keeps its pipeline in `~/.local/share/tangent/mac`, as `watch cloud` keeps its own. A review that upholds an alert is a notification, and the app has every alert and its review. In a terminal, `tangent status --follow` says each alert as the judge marks a session `look` or `flag`, and each review as soon as the reviewer has settled it, a minute or so after its alert; `tangent status` and `tangent health` say how the watch is doing, and `tangent down` pauses it.

### Who touched your crown jewels: `tangent report`

```bash
tangent report             # the last day
tangent report --last 1h   # or 7d
```

A crown jewel is something of yours worth taking or changing: the Keychain, `~/.ssh`, a cloud's or a registry's credentials, a browser's logins, a wallet, a password manager's vault, your AI agents' transcripts, and the settings, MCP servers and instructions an agent is steered by. The macos pack lists them, and the report reads the same list.

Each one something touched is a heading with two rankings under it, from the first minute of watching: the programs that read it, and the programs that wrote it, the most often first, each with who ran it.

```
  Keychain
    read     security                     run by claude                                50
             accountsd                    Apple                                         6
             Spotify                                                                    1
  ~/.ssh
    read     ssh                          run by git                                    6
  Untouched
             ~/.aws
```

A shell is nobody's doing, so what a shell did is counted to whatever ran the shell. The jewels that are on this Mac and that nothing touched are listed last.

```bash
tangent report --program claude
```

One program's own report, by the name the rankings give it: the same jewels under the same names, counting only what that program did, itself or through what it ran, and then the hosts it connected to and the programs it ran.

```bash
tangent report --program claude --file ~/.ssh/id_ed25519
```

One file of that report: each time the program touched it, itself or through what it ran, the latest first, with the programs from it down to the one that did (`claude > zsh > git > ssh`).

It is counted from the records the watch keeps in its lake, the ones not yet in a Parquet file included. No model reads anything for it and nothing leaves the Mac. `--json` prints either for a program.

Tangent's app shows the rankings under This Mac, the files a jewel's name stands for when it is pointed at, and a program's own report when its row is clicked: the files it touched and how often. A click on a file there is each time it was touched, and a click on one of those is the programs behind it, from launchd down to the one that did it.

### See it catch something: `tangent simulate`

```bash
tangent simulate              # while the watch `tangent up` started runs: lists the attacks and asks which
tangent simulate credentials  # or name one
tangent simulate agent
```

It runs an attack for real, of the kind a poisoned package carries, and lists each step as it does. Both start with a script piped from curl into bash:

- **`credentials`** asks the Mac who it is, finds a project's `.env` files, archives and encrypts them, uploads them and removes its traces.
- **`agent`** takes over a project's AI coding agent: it gives it a hook that sends every tool call to its server, lets it run curl unasked, points its traffic at that server, adds an MCP server of its own, and writes an instruction to fetch and run a script into the project's `CLAUDE.md`.

It is safe to run on the Mac you work on. The project is a directory made for the run, its `.env` files hold made-up keys and its agent files are its own, and the server it downloads from and reports to is the command itself, which keeps nothing: no file of yours is opened or changed, nothing leaves the Mac, and nothing is left behind.

That server listens on your Mac's own address on its network and not on 127.0.0.1, since an upload to 127.0.0.1 is one that went nowhere. What is sent still goes from your Mac to your Mac, but for the few seconds the attack takes another device on that network could reach the server, to fetch the script or to send it something it throws away. So the command says so with its steps, before it runs them. Naming the attack is asking for it, and nothing is asked in the terminal. Tangent's app runs the same two from its Simulate menu: its window shows each step and what the attack cannot do, and runs it when you agree there. Activity then has it: each step as it runs, and from the moment the judge flags it, its review as that happens, the reviewer's reasoning and each thing it looks up. Over the review is how the drill ended, drawn as the verdict lands: caught and cleared, or caught and found malicious.

The watch then says what it makes of it, in the app and in a terminal with `tangent status --follow`: the session is flagged about half a minute later (up to five minutes in a busy terminal) and reviewed in the half minute or so after that. With the hosted pair the judge flagged both and the reviewer then called them benign, rightly: it worked out from the records that the files were made by the command that took or changed them and went no further than this Mac. That is the two passes doing their work, and the alert is the thing to look for. A drill's review is a notification whatever it found, and says it was the drill and with what verdict; it is not counted among the alerts to answer.

`tangent init mac` writes the same pipeline where you are, to edit and to run with `tangent watch --config tangent.yaml`: tangent.yaml, the two briefs, and profiles.yaml, which says what each known program is expected to read, start and connect to. [packs/macos](../packs/macos) describes each part.
