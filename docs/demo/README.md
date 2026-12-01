# The README's demo

`docs/img/demo.gif` is drawn by `demo.html` and captured a frame at a time by
`render.mjs`:

```bash
node docs/demo/render.mjs     # writes docs/img/demo.gif, and docs/demo/demo.mp4 to post
```

It needs a Mac with Google Chrome, ffmpeg and Node 22 or later. Open
`demo.html` in a browser to watch it play, add `?t=12` to hold one moment, or
take a few moments as PNGs with `node docs/demo/render.mjs --at=6,12`.

## What it shows

A developer installs an update to an editor extension. The update hides a
backdoor. Tangent's judge flags it, its reviewer confirms it, and two
notifications arrive. The rest is Tangent's app:

1. The alert: what happened and what to check first.
2. Activity: every session that was judged, as a flow graph.
3. The look-alike from earlier (the developer adding their own SSH key), which
   was reviewed and cleared with no alert.
4. A flagged session's page: what ran, and what started it.
5. This Mac: which programs read the SSH keys, the Keychain and browser logins.

## What is real, and what is the demo's

**The app's screens are the app.** Every screen in the window is a frame in
`frames/`, drawn by the app's own SwiftUI views (`packs/macos/sensor`) from a
real watch's directory. Nothing in them is mocked up or edited.

**The watch is a real run.** The frames come from tangent-eval's
[trojanised extension case](https://github.com/EthanBlackburn/tangent-eval/tree/main/macos/cases/cursor-extension):
its look-alike recording and then its attack recording, played one after the
other into one `tangent watch` on 2026-12-01, with Claude Haiku 5.5 judging and
Claude Sonnet 5.5 reviewing. The run judged 47 summaries of 29 sessions, raised
4 alerts and wrote 4 reviews: the look-alike's two were cleared, the attack's
two were found malicious. Every word in the app and in the banners is that
run's.

What differs from a watch on your Mac:

- **The records come from recordings, not a sensor.** Each recording is a few
  minutes of a VM. Their times are moved to the time they are played at, so the
  app shows them as the last few minutes.
- **The two recordings were separate VMs.** They share a Terminal session
  number, so the attack's Terminal session joins the look-alike's. The flow
  graph counts it under Repeats.
- **The watch is tangent 0.3.8 with one change**, `make/status.patch`: a watch
  run from a config file keeps the status the app reads, as `tangent up`'s
  watch does. Without it the app has nothing to say the watch is running.
- **The reviewer could read no files**, since the VM's files are not on the Mac
  the recording is played on.

**The demo adds the rest:**

- The desktop, the terminal and the banners are drawn by `demo.html`. The
  banners' words are the run's, worded as `crates/cli/src/follow.rs` words a
  notification. The commands typed are the case's `attack.sh`; the two lines
  `code` prints are not from the run.
- The pointer, its clicks and the scrolling. Each click lands on what opens the
  next screen in the app. A page that scrolls is the same page drawn in a
  taller window, moved behind the window's edge.
- Time is compressed. The "50 seconds later" is the run's: the extension ran at
  18:07:38 and its review was written at 18:08:28.
- The captions.

## Making it again

A new run gives new words, and may flag a different number of sessions. After
one, check the places and times in `story.js` against the new frames.

```bash
# 1. tangent, from this checkout, with the status patch
git apply docs/demo/make/status.patch
cargo build --release -p tangent-cli
git apply -R docs/demo/make/status.patch

# 2. the two recordings through one watch (costs about $0.35 of model use)
#    RECORDINGS is tangent-eval's recordings of the case; the key is read from
#    the Keychain by tangent itself, as `tangent up` stored it
mkdir -p /tmp/demo/tangent
TANGENT=target/release/tangent TANGENT_DEMO_STATUS=1 python3 -I docs/demo/make/replay.py \
  /tmp/demo/tangent/mac RECORDINGS/cursor-extension/twin RECORDINGS/cursor-extension/attack

# 3. the app's frames, from that watch
docs/demo/make/frames.sh /tmp/demo target/release/tangent

# 4. the banners' words in story.js (NOTES) are the malicious reviews' findings,
#    from /tmp/demo/tangent/mac/reviews.ndjson; then the GIF and the MP4
node docs/demo/render.mjs
```

What `make/` holds:

- `replay.py` plays recordings into one watch and keeps the status as it was
  just before the watch was stopped.
- `frames.sh` builds the app's views with `harness.swift` in place of the app's
  start, and draws the pages `steps` lists. No window is shown and nothing is
  installed.
- `clock.c` is the clock the frames are drawn by: the moment the recordings
  ended, so a page says "1m ago" whenever the frames are drawn.
- The frames are drawn with an empty home directory. This Mac's page also
  lists what is in the home it runs in, and that would be the Mac the frames
  are drawn on, not the run.
