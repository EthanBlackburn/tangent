#!/bin/bash
# icon.sh: AppIcon.icns from icon.svg, at each size macOS asks for an app's
# icon in. Run it after changing icon.svg, and commit what it writes.
#
# It needs rsvg-convert (brew install librsvg).
set -euo pipefail
cd "$(dirname "$0")"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
set="$work/AppIcon.iconset"
mkdir "$set"
for size in 16 32 128 256 512; do
  rsvg-convert -w $size -h $size icon.svg -o "$set/icon_${size}x${size}.png"
  rsvg-convert -w $((size * 2)) -h $((size * 2)) icon.svg -o "$set/icon_${size}x${size}@2x.png"
done
iconutil -c icns -o AppIcon.icns "$set"
echo "written: $(pwd)/AppIcon.icns"
