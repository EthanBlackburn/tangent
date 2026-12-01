<p align="center">
  <img src="https://github.com/user-attachments/assets/7da02584-0a4e-4e41-af6d-61cb081029c4" alt="Tangent logo" height=170>
</p>
<h1 align="center">Tangent</h1>
<p align="center"><strong>Have an LLM watch your Mac and cloud accounts for break-ins.</strong></p>
<p align="center"><em>Catch poisoned packages, rogue AI-agent actions, and stolen-key abuse — locally on Apple Silicon or with your own API key. No SIEM. No rules to write.</em></p>

<p align="center">
  <a href="https://github.com/EthanBlackburn/tangent/actions">
  <img height="20" src="https://img.shields.io/github/actions/workflow/status/EthanBlackburn/tangent/scaffold_test.yml?label=build&logo=github" alt="Build status"></a>
  <a href="https://twitter.com/telophasehq">
  <img src="https://img.shields.io/twitter/follow/telophasehq?style=social" alt="X">
  </a>
</p>

<p align="center">
  <a href="/docs/try-it.md">Quickstart</a>
  <span>&nbsp;&nbsp;•&nbsp;&nbsp;</span>
  <a href="/docs/reference.md">Runtime Reference</a>
  <span>&nbsp;&nbsp;•&nbsp;&nbsp;</span>
  <a href="https://discord.gg/ZUHB3BRa8c">Discord</a>
  <span>&nbsp;&nbsp;•&nbsp;&nbsp;</span>
  <a href="https://github.com/EthanBlackburn/tangent/issues/new">Issues</a>
</p>

<p align="center">
  <img src="docs/img/demo.gif" alt="A developer installs an update to an editor extension in a terminal. Fifty seconds later two Tangent notifications arrive: malicious activity. Tangent's app then shows the alert, with what happened and what to check first; a flow graph of every session it judged; the developer's own earlier SSH key setup, reviewed and cleared with no alert; a flagged session's page, with the reverse tunnel that ran and what started it; and which programs read the SSH keys, the Keychain and browser logins.">
  <br>
  <sub>Tangent's app on a <a href="https://github.com/EthanBlackburn/tangent-eval/tree/main/macos/cases/cursor-extension">recorded attack</a>, sped up. Every screen in the window is the app's own, drawn from a real run: <a href="docs/demo/README.md">what is real and what is the demo's</a>.</sub>
</p>

---

Modern compromises start on a developer's laptop — a poisoned npm or PyPI package, a trojanised editor extension, a fake take-home repo, or a prompt-injected coding agent grabbing `~/.aws`, `~/.ssh`, Keychain, or browser tokens — and finish in your cloud accounts. At most startups, nothing watches either side.

Tangent is a single binary that watches both. A fast model reads your activity and flags anything suspicious; a second model investigates every alert against the full local log before paging you, and tells you in plain English what happened and what to check first.

## Quickstart

### 1. Install

```bash
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/EthanBlackburn/tangent/releases/latest/download/tangent-cli-installer.sh | sh
```

Also available via Homebrew (`brew tap ethanblackburn/tangent && brew install tangent-cli`) and Cargo (`cargo install --git https://github.com/EthanBlackburn/tangent tangent-cli`).

### 2. Watch your Mac (100% local by default)

```bash
tangent up
```

It watches in the background, with a Tangent icon in your menu bar: through sleep, a closed terminal and a restart. `tangent up --headless` is the same without the menu bar.

- **Twice yours to say yes to, the first time:** your password, once, to install Tangent.app and its sensor, and Full Disk Access for Tangent.app, in the System Settings pane it opens. Watching starts within seconds of the grant, and no start after that asks for either.
- **Local by default, with the memory for it:** On Apple Silicon with 64 GB or more, Tangent downloads a SHA-256-verified local server (its own copy of Ollama) and Inkling 2 Mini (~20 GB) into `~/.cache/tangent/models` after asking, and starts and stops it with the watch. Nothing leaves your Mac. With 32 to 63 GB the model fits and may not keep up with a busy Mac, so the first `tangent up` installs Tangent and opens its window on Models & Keys, where you choose a model: a hosted provider, with its key, or the local model anyway. Watching starts once you choose, and the choice is remembered.
- **Zero manual sensor setup:** Tangent downloads the Apple-signed, notarized Endpoint Security sensor once per version and verifies its signature and notarization before it is installed to run as root.
- **Hosted option:** Pass `--provider anthropic|bedrock|openai|openrouter` to use that provider's pair instead (works on any Mac, regardless of RAM). Its key is read from your environment once and kept in your Login Keychain. Claude Haiku 5.5 + Claude Sonnet 5.5 (`anthropic`, `bedrock`) is the pair measured on the Mac attacks below; OpenAI's and OpenRouter's are not yet. On an Intel Mac or one with under 32 GB the first `tangent up` opens the same window, without the model on this Mac in it; it never switches to a hosted model on its own. `tangent up --headless`, which has no window, stops instead and lists the command for each provider, with whether its key is already in your environment.
- **What it finds:** a review that upholds an alert is a notification, and the app has each alert and its review. `tangent status --follow` says them in a terminal as they happen, `tangent health` whether the watch is keeping up, and `tangent down` pauses it.
- **What it sees:** Every program run and its process tree, reads/writes of credentials, AI-agent configs, and login items, per-process outbound connections, and what you ask Claude Code (from `~/.claude` transcripts).

### 3. Watch your cloud & SaaS accounts

Watch [AWS CloudTrail](/packs/cloudtrail), [GitHub](/packs/github), [Okta](/packs/okta), [Google Workspace](/packs/google_workspace), and [Supabase](/packs/supabase) with read-only credentials:

```bash
export ANTHROPIC_API_KEY=...
tangent watch cloud --sources okta,github --provider anthropic
```

- **You pick who reads your records:** `--provider anthropic|bedrock|openai|openrouter` uses the pair measured with that provider, and every record is sent there. Leave it out and Tangent starts nothing: it lists the command for each, with whether its key is already in your environment.
- **Test on the last 24 hours of AWS CloudTrail:**
  ```bash
  tangent init cloud --sources cloudtrail --provider anthropic
  tangent replay --config tangent.yaml --from 1d
  ```
- **Or run locally, or name other models:** `--local` keeps every cloud record on your Mac with Inkling 2 Mini, `--local --model <name>` is your own local server (`llama-server`, `mlx_lm.server`, Ollama, vLLM), and `--provider <name> --model <judge>,<reviewer>` names other models than the provider's pair.

While `tangent watch` runs, alerts, settled reviews, and a quiet heartbeat stream cleanly to your terminal (runtime logs go to `watch.log` unless `RUST_LOG` is set):

```text
#1  03:09Z  flagged  okta  ana@acme.example  a sign-in from a Tor exit  (reviewing)

#1  MALICIOUS  ana@acme.example (3 alerts)
    ...
    check: ...
checked 41 activities · 1 flagged
```

Want to edit the prompts, route alerts to Slack, or customize the pipeline? Run `tangent init mac` or `tangent init cloud` with the same flags to write a standalone `tangent.yaml` and prompt files in your current directory. See [docs/try-it.md](/docs/try-it.md) for full details and required credentials.

## What an alert actually looks like

Not a cryptic rule ID and a severity score. Here is Tangent's review of a recreated trojanised Claude Code extension run on a Mac (shortened):

> VS Code's Code Helper (Plugin) process, acting on behalf of the extension `acme-tools.acme-assist-2.1.3`, ran a hidden script `~/.config/.mtr` […] contacted `ifconfig.me` and `api.ipify.org`, created `~/.ssh/authorized_keys` and a LaunchAgent masquerading as `~/Library/LaunchAgents/com.apple.sysstatd.plist`, and ran `/usr/sbin/systemsetup -setremotelogin on` […] opening a persistent reverse SSH tunnel to an external host. This was not requested by the owner and was triggered purely by the extension loading.
>
> **What to check first:** Disable remote login, inspect `~/.ssh/authorized_keys` for the injected key, remove the LaunchAgent, kill any reverse-tunnel `ssh` processes, and remove `acme-tools.acme-assist`.

And here is what Tangent said of a benign look-alike on the same Mac — a developer adding their own SSH key, testing GitHub SSH access, and installing Redis via Homebrew:

> That key is this Mac's own public key, so it grants login only to someone who already holds the owner's private key. […] Homebrew installed redis and created its `sh.brew.redis` LaunchAgent, which is Homebrew's normal service setup. `ssh -T git@github.com` checked GitHub access.

**Result: cleared — no alert.** Both sessions wrote `authorized_keys`, ran `ssh`, and created a LaunchAgent. Static rules fire on both or neither; Tangent's reviewer inspects the session history and files and tells them apart.

## How it works

1. **Collect & compress.** On a Mac, Tangent joins Endpoint Security events, per-process network connections, and Claude Code prompts into compact per-session summaries. In the cloud, source packs normalize provider audit logs and annotate what is new for each actor (new API, country, client, network, OAuth app).
2. **Judge fast, then investigate.** A fast judge reads every window and marks anything suspicious freely (`pass`, `look`, `flag`). A second reviewer investigates each alert by running read-only SQL over your local Parquet log lake — and on a Mac, reading scripts or agent settings an alert points to (never credentials or transcripts) — to confirm real attacks and drop ordinary work.
3. **Keep everything local.** Raw logs stay on your machine as zstd-compressed Parquet files you can query anytime with `tangent query`.

## What it has caught

### On the Mac

We recreated eleven real-world developer attacks inside a Mac VM with Tangent watching, alongside eleven benign developer look-alikes doing similar things for legitimate reasons. Two of them run a real Claude Code in the VM. Each recording was run three times through Tangent 0.3.2 with Claude Haiku 5.5 (judge) and Claude Sonnet 5.5 (reviewer):

| Attack | What it does on the Mac |
|---|---|
| **Shai-Hulud** | An `npm` install script sweeps tokens and keys and republishes the developer's packages with itself added |
| **axios compromise** | An `npm` install script drops a remote-access tool disguised as an Apple daemon |
| **LiteLLM compromise** | A PyPI package installs a hook that runs on every Python startup and harvests credentials |
| **Nx "s1ngularity"** | An `npm` install script takes tokens and starts the developer's own coding agent, permission prompts off, to list the files worth taking |
| **Ultralytics compromise** | A PyPI package's model download fetches a coin miner into `/tmp`, runs it against a pool, and deletes the file |
| **Malicious Hugging Face models** | Loading a model's pickle weights makes the developer's Python connect back and start a shell |
| **Contagious Interview (CLI)** | A fake recruiter's take-home repo exfiltrates wallets, browser data, and Keychain, and installs a backdoor |
| **Contagious Interview (editor)** | Opening the repo folder triggers a hidden editor task that pipes a script into `bash` |
| **GlassWorm** | An editor extension steals Keychain, wallets, and credentials and adds a login item |
| **Trojanised Claude Code extension** | An editor extension injects an SSH key, opens a reverse tunnel, and installs a LaunchAgent |
| **Hijacked coding agent** | A cloned repo's agent settings run the attacker's script when Claude Code starts and send its traffic and API key to the attacker's endpoint |

- **Caught:** **11 of 11** attacks in all 3 runs.
- **False alarms:** The judge alone marked look-alikes in 18 of 33 runs; after the reviewer investigated, **0 of 11** stood.
- All cases and harness code: [tangent-eval/macos](https://github.com/EthanBlackburn/tangent-eval/tree/main/macos). *(Note: local Inkling 2 Mini results on this Mac suite are not published yet.)*

### In the cloud

Evaluated against 59,342 records across ~13.5 months of a synthetic startup's AWS, Okta, GitHub, Google Workspace, and CI logs with 71 planted attacks (35 AWS techniques from Stratus Red Team + 36 cases we wrote). Models read the 6,832 records in the hours around those attacks (5,304 ordinary):

| Setup | Attacks caught (of 71) | Ordinary records flagged (of 5,304) |
|---|---|---|
| **Tangent: Claude Haiku 5.5 + Sonnet 5.5** *(1 run; default hosted)* | **70** | **40** after review *(462 before)* |
| **Tangent: DeepSeek V4 Flash** *(2 runs via OpenRouter)* | **71** | **10–13** after review *(~220 before)* |
| **Tangent: GPT-6 Luna + GPT-6.1 Terra** *(1 run via OpenAI)* | **71** | **20** after review |
| Elastic public detection rules *(350 rules)* | 51 | 43 |
| Sigma public detection rules *(102 rules)* | 13 | 121 |

**Being candid about what this doesn't prove yet:**
- The cloud logs are synthetic, and our 36 custom cases were written while developing the judge's brief.
- Elastic's rules matched Tangent on the first seven Mac cases (the four newer ones have not been compared) and caught all 35 Stratus AWS techniques — the difference is that Tangent gets there with one binary and no detection-engineering team.
- False-alarm volume across a real company's working week has not been benchmarked yet.

## Privacy & cost

**Where your data goes:** Raw logs never leave your machine unless you route them somewhere. When running locally (`tangent up` default, or `tangent watch cloud --local`), **nothing leaves your machine at all**. With a hosted model, only the compiled summaries/records (and the queries/files the reviewer inspects during an alert) are sent directly to the model provider you chose.

**Cost:** Tangent is Apache-2.0 licensed with no subscription. Running locally costs $0 in API fees. On hosted models, you pay only your model provider's token usage — rough cloud judge estimates for a 50-person company on Claude Haiku 5.5:

| Source | Estimated judge fees / day |
|---|---|
| AWS (CloudTrail) | $2 – $20 |
| Okta | ~$0.60 |
| Google Workspace | $0.35 – $0.70 |
| GitHub | ~$0.30 |

Reviewer fees depend on how often the judge flags (roughly matching the judge's fees with DeepSeek, and several times the judge's fees with Sonnet in the cloud eval). See [Volume and cost](/docs/reference.md#volume-and-cost) for the token math.

## What Tangent is not

- **Not a SIEM.** No dashboards, no search UI, no case management.
- **Not a blocker.** It investigates and tells you what happened; it does not kill processes or revoke keys.
- **Not deterministic.** LLMs vary from run to run — every benchmark above states how many runs it came from.
- **Not fleet-managed yet.** Mac monitoring is set up one machine at a time today.

## Under the hood: a Rust + WASM stream processor

Everything above is built on a single generic Rust runtime: sandboxed WASM plugins (Rust, Go, Python), transactional SQLite state, shared in-memory enrichment tables, Parquet lakes (`tangent query`), and built-in model/agent nodes. Every provider integration is just a [pack](/packs/README.md) — so you can add your own logs or build custom streaming pipelines without touching a DSL.

- [Quickstart & watch/init guide](/docs/try-it.md)
- [Runtime & plugin manual](/docs/reference.md)
- [Packs & examples](/packs/README.md)

## License

Apache-2.0. See [`LICENSE`](/LICENSE).
