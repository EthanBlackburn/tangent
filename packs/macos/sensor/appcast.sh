#!/bin/bash
# appcast.sh: build/appcast.xml, which tells a Tangent that is installed that
# build/Tangent.dmg is to be had. A release uploads it beside the image, and
# every Tangent reads the latest release's (Info.plist's SUFeedURL).
#
#   SPARKLE_ED_PRIVATE_KEY=... ./appcast.sh v0.5.2      # a release: the key from its secrets
#   ./appcast.sh v0.5.2                                 # the key from this Mac's Keychain
#   ./appcast.sh v0.5.2 URL                             # the image is at URL, not in the release
#
# The image is signed here with Tangent's update key, and the signature is in
# the appcast: Sparkle installs nothing whose signature is not that key's
# (Info.plist's SUPublicEDKey), whoever served it. The key was made once, with
# Sparkle's generate_keys, and its private half is in the Keychain of whoever
# made it and in the repository's secrets, and nowhere in the repository.
#
# It names one release, this one: a Tangent is offered the latest and no
# other.
set -euo pipefail
cd "$(dirname "$0")"

tag=${1:?which release: ./appcast.sh v0.5.2}
dmg=build/Tangent.dmg
app=build/Tangent.app
url=${2:-https://github.com/EthanBlackburn/tangent/releases/download/$tag/Tangent.dmg}
[ -f "$dmg" ] || { echo "no $dmg: ./dmg.sh first" >&2; exit 1; }
sign=$(ls build/sparkle-*/bin/sign_update 2>/dev/null | tail -1)
[ -x "$sign" ] || { echo "no Sparkle in build/: ./build.sh fetches it" >&2; exit 1; }

version=$(plutil -extract CFBundleVersion raw "$app/Contents/Info.plist")
short=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
needs=$(plutil -extract LSMinimumSystemVersion raw "$app/Contents/Info.plist")
[ "v$short" = "$tag" ] || { echo "$app is $short, and the release is $tag" >&2; exit 1; }

if [ -n "${SPARKLE_ED_PRIVATE_KEY:-}" ]; then
  signature=$(printf '%s' "$SPARKLE_ED_PRIVATE_KEY" | "$sign" --ed-key-file - -p "$dmg")
else
  signature=$("$sign" -p "$dmg")
fi
[ -n "$signature" ] || { echo "the image was not signed" >&2; exit 1; }
# The key it was signed with is the one the app holds, or no Tangent that is
# installed would take this release, and none would say so.
public=$(plutil -extract SUPublicEDKey raw Info.plist)
cat > build/signed.swift <<'SWIFT'
import CryptoKit
import Foundation
let said = CommandLine.arguments
guard let image = try? Data(contentsOf: URL(fileURLWithPath: said[1]), options: .mappedIfSafe),
      let signature = Data(base64Encoded: said[2]),
      let key = Data(base64Encoded: said[3]).flatMap({ try? Curve25519.Signing.PublicKey(rawRepresentation: $0) }),
      key.isValidSignature(signature, for: image)
else { exit(1) }
SWIFT
swift build/signed.swift "$dmg" "$signature" "$public" || { echo "the image is not signed with the key in Info.plist ($public): the wrong key signed it" >&2; exit 1; }
rm build/signed.swift

cat > build/appcast.xml <<EOF
<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0" xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">
    <channel>
        <title>Tangent</title>
        <link>https://github.com/EthanBlackburn/tangent/releases</link>
        <description>Tangent for macOS.</description>
        <language>en</language>
        <item>
            <title>Tangent $short</title>
            <link>https://github.com/EthanBlackburn/tangent/releases/tag/$tag</link>
            <sparkle:version>$version</sparkle:version>
            <sparkle:shortVersionString>$short</sparkle:shortVersionString>
            <sparkle:minimumSystemVersion>$needs</sparkle:minimumSystemVersion>
            <pubDate>$(LC_ALL=C date -u "+%a, %d %b %Y %H:%M:%S +0000")</pubDate>
            <enclosure url="$url" length="$(stat -f %z "$dmg")" type="application/octet-stream" sparkle:edSignature="$signature"/>
        </item>
    </channel>
</rss>
EOF
xmllint --noout build/appcast.xml
echo "written: $(pwd)/build/appcast.xml, Tangent $short signed for the key $public"
