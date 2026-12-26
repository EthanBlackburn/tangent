# linux

A Linux machine where AI coding agents run, read by
[packs/linux](/packs/linux) and judged by [packs/judge](/packs/judge), as
[macos](../macos) is for a Mac: each record goes to the lake, and each
session (a terminal tab, a remote shell, an app, an agent, a systemd unit's
run, with everything it ran) is summed up five minutes at a time for the
judge, whose answer is pass, look or flag; each look or flag goes to
`alerts.ndjson`, once a turn. One config, one process.

`tangent up` runs this pipeline in the background with nothing to keep, and
`tangent init linux` writes it as one file
([Try it](/docs/try-it.md#this-linux-machine-tangent-up)). This directory is
the same pipeline from the packs, for working on them:

```bash
../enrich/setup.sh data                        # once: the address tables that name a connection's network owner
(cd ../../packs/linux/sensor && cargo build --release)   # once: the sensor (its README has what that needs)
tangent plugin compile --config review.yaml    # once: the pack's plugins, and the reviewer's
tangent watch --config tangent.yaml             # a model on a server of yours: JUDGE_URL, JUDGE_MODEL
tail -f alerts.ndjson                          # in another terminal
```

`tangent watch` is the whole capture: the `linux` source in tangent.yaml
(packs/linux/README.md) asks for your password once, through sudo, and
starts the sensor as root, which says what was already running, every
program started, the files of the pack's paths and each connection; and it
reads what you ask Claude Code from the transcripts under `~/.claude`.
Tangent runs as you and names itself as the capture, so the plugin leaves
out what it and the programs under it do. Ctrl-C stops it all; tangent
finishes the sessions it holds first.

The sensor is [packs/linux/sensor](/packs/linux/sensor), the pack's eBPF
programs and their reader. `sensor:` in tangent.yaml names the one you
built; left out, tangent starts the installed one
(`/usr/libexec/tangent/tangent-sensor`), which tangent's package puts
there. Where `tangent up` has had root open the sensor's socket for you,
the source reads that and asks for nothing.

Your prompts to Claude Code reach the model that judges, and the lake, with
the command lines that already do.

`tangent watch --config review.yaml` also gives each alert a second look
(packs/linux/README.md, "The judge, and the second reviewer"): a model on a
server of yours (REVIEW_URL and REVIEW_MODEL, the judge's by default) reads
the alert, queries the lake, reads the scripts and the agent settings the
log points to (never credentials or transcripts), and writes what happened
and whether it was malicious to `reviews.ndjson`, as soon as the alert is
raised. Each review that stands is then a notification, where there is a
desktop to show it and `notify-send` is installed (`--no-notify` shows
none), and your answer to it is kept in `feedback.ndjson`.

A config of your own beside these (`live.yaml`, which git ignores) can
include `review.yaml` and name your sensor and your model.
