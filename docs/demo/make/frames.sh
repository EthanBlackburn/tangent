#!/bin/sh
# frames.sh DATA TANGENT: the app's frames for the demo, drawn by the app's
# own views from the watch kept in DATA/tangent/mac, into docs/demo/frames.
#
# The app is built here from packs/macos/sensor with harness.swift in the
# place of its start: nothing is installed, no window is shown, and the
# pages that ask `tangent` (This Mac, a session) ask TANGENT about DATA.
set -eu
data=$(cd "$1" && pwd)
tangent=$2
here=$(cd "$(dirname "$0")" && pwd)
sensor=$(cd "$here/../../../packs/macos/sensor" && pwd)
out=$(cd "$here/../frames" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/home"

# main.swift up to where it starts a mode, then the harness
sed '/^\/\/ Modes other than the foreground stdout sensor\./,$d' "$sensor/main.swift" > "$work/main.swift"
cat "$here/harness.swift" >> "$work/main.swift"
(cd "$sensor" && swiftc -O -suppress-warnings -target "$(uname -m)-apple-macos14.0" -o "$work/render" "$work/main.swift" notify.swift daemon.swift menubar.swift \
  keychain.swift service.swift replaced.swift updater.swift app.swift onboarding.swift howitworks.swift report.swift session.swift flow.swift drill.swift -lEndpointSecurity -lbsm)

# The pages are drawn as of the recordings' last line, whenever this is run: clock.c is the clock they read.
clang -dynamiclib -O2 -o "$work/clock.dylib" "$here/clock.c"
DEMO_NOW=$(python3 -I -c 'import json, sys; print(int(json.load(open(sys.argv[1]))["played"]) + 5)' "$data/tangent/mac/played.json")
export DEMO_NOW

# each page as the window shows it, and again in a taller window for the
# pages the demo scrolls
for tall in 600 1100; do
  suffix=""; [ "$tall" = 600 ] || suffix="-tall"
  sed "s#@OUT@#$out#g; s#@TALL@#$suffix#g; s#@DATA@#$data#g" "$here/steps" > "$work/steps"
  # An empty home: This Mac also lists what is in the home it runs in and
  # was not touched, and that is of the Mac this is drawn on, not the run.
  HOME="$work/home" XDG_DATA_HOME="$data" DYLD_INSERT_LIBRARIES="$work/clock.dylib" "$work/render" "$data/tangent/mac" "$tangent" "$work/steps" "$tall"
done
# the flow's pages are not scrolled: its graph is drawn to the window's height
rm -f "$out/alert2-tall.png" "$out/flow-tall.png" "$out/cleared-tall.png" "$out/flagged-tall.png"
