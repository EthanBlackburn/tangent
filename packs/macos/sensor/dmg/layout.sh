#!/bin/bash
# layout.sh: how Tangent.dmg's window looks when it opens, written once here
# and kept in this folder for dmg.sh to copy into every image:
#
#   background.tiff  the picture behind the icons, from background.svg, at 1x and 2x
#   DS_Store         the window's size, the icons' places and where the picture
#                    is, as Finder wrote them
#
# Run it again after changing background.svg or the numbers below, on a Mac
# with a screen, and commit what it writes. A release never runs it: Finder
# cannot be relied on to answer on a build machine.
#
#   ./layout.sh [path/to/Tangent.app]      # ../build/Tangent.app unless named
#
# It needs rsvg-convert (brew install librsvg) for the picture, and no
# Tangent image mounted while it runs: Finder keeps the picture by its path,
# /Volumes/Tangent/.background/background.tiff, so that is where this image
# has to be. (An image that a Mac mounts anywhere else, as it does a second
# Tangent beside a first, opens with the icons in their places and no picture.)
set -euo pipefail
cd "$(dirname "$0")"

app=${1:-../build/Tangent.app}
[ -d "$app" ] || { echo "no app at $app: name one, or ../build.sh first" >&2; exit 1; }
[ ! -e /Volumes/Tangent ] || { echo "a Tangent is mounted already: eject it first" >&2; exit 1; }

# the window's inside, and the middle of each icon in it: the middle of each
# half of background.svg's pane
width=520 height=320
icon=128
app_at="132, 148"
applications_at="388, 148"
# what only a Finder that shows hidden files shows: below the window
unseen_at="260, 900"
titlebar=28
bounds="{200, 120, $((200 + width)), $((120 + height + titlebar))}"

# Finder keeps the image's own path beside the picture's: one that says
# nothing of whose Mac this is
work=/private/tmp/tangent-dmg-layout
rm -rf "$work"
mkdir -p "$work/stage/.background"
mount=
trap '[ -z "$mount" ] || hdiutil detach -quiet "$mount" || true; rm -rf "$work"' EXIT

rsvg-convert -w $width -h $height background.svg -o "$work/1x.png"
rsvg-convert -w $((width * 2)) -h $((height * 2)) background.svg -o "$work/2x.png"
sips -s dpiWidth 144 -s dpiHeight 144 "$work/2x.png" > /dev/null
tiffutil -cathidpicheck "$work/1x.png" "$work/2x.png" -out background.tiff 2> /dev/null

# an image Finder can write to, with what dmg.sh puts in one
ditto "$app" "$work/stage/Tangent.app"
ln -s /Applications "$work/stage/Applications"
cp background.tiff "$work/stage/.background/background.tiff"
hdiutil create -quiet -volname Tangent -srcfolder "$work/stage" -fs HFS+ -format UDRW "$work/Tangent.dmg"
mount=$(hdiutil attach -noautoopen "$work/Tangent.dmg" | sed -n 's|^.*\(/Volumes/.*\)$|\1|p' | tail -1)
[ "$mount" = /Volumes/Tangent ] || { echo "the image mounted at '$mount', not /Volumes/Tangent" >&2; exit 1; }

# The window first, closed and opened again: an icon placed while the toolbar
# is still going away is moved down by its height. The picture last: Finder
# drops it when another option is set after it. And closed and opened once
# more, which is when Finder says where the icons ended up.
placed=$(osascript <<SCRIPT
tell application "Finder"
  tell disk "Tangent"
    open
    tell container window
      set current view to icon view
      set toolbar visible to false
      set statusbar visible to false
      set bounds to $bounds
    end tell
    close
    open
    delay 2
    tell container window
      set toolbar visible to false
      set statusbar visible to false
      set bounds to $bounds
    end tell
    set opts to icon view options of container window
    tell opts
      set arrangement to not arranged
      set icon size to $icon
      set text size to 13
      set label position to bottom
    end tell
    set position of item "Tangent.app" to {$app_at}
    set position of item "Applications" to {$applications_at}
    repeat with unseen in {".background", ".fseventsd", ".Trashes"}
      try
        set position of item (unseen as text) to {$unseen_at}
      end try
    end repeat
    set background picture of opts to file ".background:background.tiff"
    close
    open
    delay 2
    set here to {position of item "Tangent.app", position of item "Applications", bounds of container window}
    close
    return here
  end tell
end tell
SCRIPT
)
wanted="$app_at, $applications_at, $(echo "$bounds" | tr -d '{}')"
[ "$placed" = "$wanted" ] || { echo "Finder has the icons and window at '$placed', not '$wanted'" >&2; exit 1; }

# Finder writes the file whole only as the image is let go
hdiutil detach -quiet "$mount"
mount=$(hdiutil attach -noautoopen -nobrowse -readonly "$work/Tangent.dmg" | sed -n 's|^.*\(/Volumes/.*\)$|\1|p' | tail -1)
cp "$mount/.DS_Store" DS_Store
if grep -a -q -e "$(id -un)" -e "$HOME" DS_Store; then
  echo "DS_Store has this Mac's user in it" >&2
  exit 1
fi
echo "written: $(pwd)/background.tiff and $(pwd)/DS_Store"
