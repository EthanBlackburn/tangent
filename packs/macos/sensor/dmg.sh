#!/bin/bash
# dmg.sh: build/Tangent.app, with tangent in it and notarized, as
# build/Tangent.dmg: the disk image a person opens to drag Tangent to
# Applications, and the one a Homebrew cask downloads.
#
#   TANGENT=/path/to/tangent ./build.sh developer-id.provisionprofile "Developer ID Application"
#   ./notarize.sh --keychain-profile NAME          # the app: notarized, the ticket stapled on
#   ./dmg.sh --keychain-profile NAME               # or --key FILE --key-id ID --issuer UUID, as notarize.sh
#
# The image is signed by whoever signed the app and notarized in its own
# right, with its own ticket stapled on: Gatekeeper then lets it open on a
# Mac that is offline, and the app in it run there, being stapled itself.
set -euo pipefail
cd "$(dirname "$0")"

app=build/Tangent.app
dmg=build/Tangent.dmg
[ -x "$app/Contents/MacOS/tangent" ] || { echo "no tangent in $app: TANGENT=/path/to/tangent ./build.sh PROFILE \"Developer ID Application\" first" >&2; exit 1; }
xcrun stapler validate -q "$app" || { echo "$app is not notarized: ./notarize.sh first" >&2; exit 1; }
[ $# -gt 0 ] || { echo "say how to sign in to the notary: --keychain-profile NAME, or --key FILE --key-id ID --issuer UUID" >&2; exit 1; }
identity=$(codesign -dvv "$app" 2>&1 | sed -n 's/^Authority=\(Developer ID Application.*\)$/\1/p' | head -1)
[ -n "$identity" ] || { echo "$app is not signed with a Developer ID" >&2; exit 1; }

# the app, and where it goes, side by side. And how the window looks when it
# opens: its size, the icons' places and the picture behind them, an arrow
# from the one to the other, as dmg/layout.sh had Finder write them once.
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
ditto "$app" "$stage/Tangent.app"
ln -s /Applications "$stage/Applications"
mkdir "$stage/.background"
cp dmg/background.tiff "$stage/.background/background.tiff"
cp dmg/DS_Store "$stage/.DS_Store"
rm -f "$dmg"
# lzma: tangent is most of the image, and this is half of what zlib makes of it.
# HFS+, as the image the window was laid out on: it is the filesystem Apple
# says to give an image whose window has a picture.
hdiutil create -quiet -volname Tangent -srcfolder "$stage" -fs HFS+ -format ULMO "$dmg"
codesign --sign "$identity" --timestamp "$dmg"

xcrun notarytool submit "$dmg" --wait --output-format json "$@" > build/notary-dmg.json
status=$(plutil -extract status raw build/notary-dmg.json)
if [ "$status" != Accepted ]; then
  echo "the notary said $status: xcrun notarytool log $(plutil -extract id raw build/notary-dmg.json) says why" >&2
  exit 1
fi
xcrun stapler staple "$dmg"
spctl --assess --type open --context context:primary-signature "$dmg"
echo "notarized: $(pwd)/$dmg"
