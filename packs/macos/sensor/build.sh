#!/bin/bash
# build.sh: tangent-sensor, compiled, wrapped and signed.
#
#   ./build.sh /path/to/sensor.provisionprofile              # signed "Apple Development"
#   ./build.sh /path/to/sensor.provisionprofile "Developer ID Application"
#   ./build.sh                                               # signed ad hoc: shows notifications, and says "not entitled" as the sensor
#   TANGENT=/path/to/tangent ./build.sh ...                  # with tangent itself in the bundle
#
# Sparkle, which fetches and installs Tangent's updates, is in the bundle
# too: its own release, fetched once into build/ and held to its checksum,
# with libTangentUpdates.dylib (updates.swift) beside it, which is what
# links it. Each piece of it is signed as the app is. Only a build signed
# with the Developer ID says where its updates are: another is not what the
# appcast offers, and looks for none.
#
# Endpoint Security's entitlement is one Apple grants to a team, and a
# provisioning profile is what says so to macOS. A profile has to sit in a
# bundle, so the binary is built as build/Tangent.app/Contents/MacOS/tangent-sensor
# with the profile beside it, and signed with the entitlements the profile
# itself lists: the bundle's identifier and the team are read from the
# profile, and neither is written here. The bundle's version is tangent's,
# from the workspace's Cargo.toml, so a sensor says which release it is of.
#
# TANGENT names a `tangent` to carry in the bundle, beside the sensor, as
# Contents/MacOS/tangent: the one app is then all of tangent on a Mac. It is
# signed as the sensor is, under the hardened runtime, with
# tangent.entitlements, which says what it needs there and why. A release's
# is one binary for both kinds of Mac (lipo), as the sensor is.
set -euo pipefail
cd "$(dirname "$0")"

profile=${1:-}
identity=${2:-Apple Development}
tangent=${TANGENT:-}
[ -z "$tangent" ] || [ -f "$tangent" ] || { echo "TANGENT names no file: $tangent" >&2; exit 1; }
# macOS names an app by its file, not its Info.plist: notifications say Tangent
app=build/Tangent.app
# a bundle's version is digits and dots: 0.2.0-rc.1 is written 0.2.0
version=$(sed -n 's/^version = "\([0-9.]*\).*"$/\1/p' ../../../Cargo.toml | head -1)
[ -n "$version" ] || { echo "no version in the workspace's Cargo.toml" >&2; exit 1; }
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
# what its notifications are shown under (notify.swift)
cp AppIcon.icns "$app/Contents/Resources/"

# Sparkle as its project released it, by the checksum of the release this
# was written against: a newer one is a change to both lines.
sparkle=2.10.1
sparkle_sum=1a856d2a9edb8e628de88121d7be04cf0e2167f8641650b78fca00b14244cf27
sparkle_dir=build/sparkle-$sparkle
if [ ! -d "$sparkle_dir/Sparkle.framework" ]; then
  curl -fsSL --retry 3 -o build/sparkle.tar.xz "https://github.com/sparkle-project/Sparkle/releases/download/$sparkle/Sparkle-$sparkle.tar.xz"
  echo "$sparkle_sum  build/sparkle.tar.xz" | shasum -a 256 -c - > /dev/null || { echo "Sparkle $sparkle is not the file this was written against" >&2; exit 1; }
  rm -rf "$sparkle_dir"
  mkdir -p "$sparkle_dir"
  tar -xJf build/sparkle.tar.xz -C "$sparkle_dir"
  rm build/sparkle.tar.xz
fi

# both kinds of Mac in one binary, for macOS 14 and later (Info.plist says so
# too): the first where macOS holds a job to who signed it (jobs/'s
# SpawnConstraint), which is what lets the sensor run from the app itself
# the list of watched paths, the one plugin macos reads, as edits.swift's rules
{ echo 'let pathRules = #"""'; cat ../paths.txt; echo '"""#'; } > build/paths.swift
for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos14.0" -o "build/tangent-sensor.$arch" main.swift notify.swift daemon.swift menubar.swift keychain.swift service.swift replaced.swift updater.swift app.swift onboarding.swift howitworks.swift report.swift session.swift flow.swift drill.swift edits.swift hash.swift freezes.swift build/paths.swift -lEndpointSecurity -lbsm
done
lipo -create build/tangent-sensor.arm64 build/tangent-sensor.x86_64 -output "$app/Contents/MacOS/tangent-sensor"
rm build/tangent-sensor.arm64 build/tangent-sensor.x86_64
[ -z "$tangent" ] || cp "$tangent" "$app/Contents/MacOS/tangent"

# Sparkle, and what links it, where the menu bar opens them from
# (updater.swift). tangent-sensor links neither: it is the sensor too.
frameworks=$app/Contents/Frameworks
mkdir -p "$frameworks"
ditto "$sparkle_dir/Sparkle.framework" "$frameworks/Sparkle.framework"
for arch in arm64 x86_64; do
  swiftc -O -target "$arch-apple-macos14.0" -emit-library -module-name TangentUpdates -o "build/libTangentUpdates.$arch.dylib" updates.swift \
    -F "$sparkle_dir" -framework Sparkle -Xlinker -install_name -Xlinker @rpath/libTangentUpdates.dylib -Xlinker -rpath -Xlinker @loader_path
done
lipo -create build/libTangentUpdates.arm64.dylib build/libTangentUpdates.x86_64.dylib -output "$frameworks/libTangentUpdates.dylib"
rm build/libTangentUpdates.arm64.dylib build/libTangentUpdates.x86_64.dylib
# Sparkle's own programs, then Sparkle, then what links it: what is inside is
# signed before what holds it. `sign` is given how, by each kind of build.
sign_frameworks() {
  local sparkle_in=$frameworks/Sparkle.framework/Versions/B
  sign "$sparkle_in/XPCServices/Installer.xpc"
  sign --preserve-metadata=entitlements "$sparkle_in/XPCServices/Downloader.xpc"
  sign "$sparkle_in/Autoupdate"
  sign "$sparkle_in/Updater.app"
  sign "$frameworks/Sparkle.framework"
  sign "$frameworks/libTangentUpdates.dylib"
}
# A build that is not a release's looks for no updates.
no_updates() { for key in SUFeedURL SUPublicEDKey SUEnableAutomaticChecks SUAllowsAutomaticUpdates; do plutil -remove "$key" "$app/Contents/Info.plist"; done; }

if [ -z "$profile" ]; then
  sed -e "s/BUNDLE_ID/dev.tangent.sensor/" -e "s/VERSION/$version/" Info.plist > "$app/Contents/Info.plist"
  no_updates
  sign() { codesign --force --sign - "$@"; }
  sign_frameworks
  # signed ad hoc, so macOS takes the bundle for one app, by its Info.plist,
  # and lets it ask to show notifications; the linker's signature is the
  # binary's alone, under another identifier, and macOS never asks for that
  codesign --force --sign - "$app"
  echo "built $app $version, signed ad hoc: it shows notifications, and cannot open an Endpoint Security client"
  exit 0
fi

# what the profile grants, and to which identifier
security cms -D -i "$profile" > build/profile.plist
plutil -extract Entitlements xml1 -o build/entitlements.plist build/profile.plist
app_id=$(plutil -extract Entitlements.com\\.apple\\.application-identifier raw build/profile.plist)
bundle_id=${app_id#*.}
if ! plutil -extract Entitlements.com\\.apple\\.developer\\.endpoint-security\\.client raw build/profile.plist >/dev/null 2>&1; then
  echo "$profile does not grant com.apple.developer.endpoint-security.client: add the Endpoint Security capability to the App ID and make the profile again" >&2
  exit 1
fi

sed -e "s/BUNDLE_ID/$bundle_id/" -e "s/VERSION/$version/" Info.plist > "$app/Contents/Info.plist"
case "$identity" in "Developer ID"*) ;; *) no_updates ;; esac
cp "$profile" "$app/Contents/embedded.provisionprofile"
# The jobs the app registers for itself (service.swift), where macOS looks
# for them. The watch is tangent's, and is there when tangent is.
team_id=$(plutil -extract Entitlements.com\\.apple\\.developer\\.team-identifier raw build/profile.plist)
mkdir -p "$app/Contents/Library/LaunchDaemons" "$app/Contents/Library/LaunchAgents"
job() { sed -e "s/BUNDLE_ID/$bundle_id/g" -e "s/TEAM_ID/$team_id/g" -e '/^<!--$/,/^-->$/d' -e '/^<!--.*-->$/d' "jobs/$1" > "$app/Contents/Library/$2/$1"; plutil -lint -s "$app/Contents/Library/$2/$1"; }
job com.ethanblackburn.tangent.sensor.daemon.plist LaunchDaemons
job com.ethanblackburn.tangent.sensor.menubar.plist LaunchAgents
[ -z "$tangent" ] || job com.ethanblackburn.tangent.sensor.watch.plist LaunchAgents
# a build to hand out is notarized, and Apple's notary wants its time of signing
stamp=--timestamp=none
case "$identity" in "Developer ID"*) stamp=--timestamp ;; esac
# what is inside is signed before what holds it: the bundle's seal covers it
sign() { codesign --force --options runtime "$stamp" --sign "$identity" "$@"; }
sign_frameworks
if [ -n "$tangent" ]; then
  # named for the product, as the bundle is for its sensor: com.example.tangent of com.example.tangent.sensor
  codesign --force --options runtime "$stamp" --sign "$identity" --identifier "${bundle_id%.*}" --entitlements tangent.entitlements "$app/Contents/MacOS/tangent"
fi
codesign --force --options runtime "$stamp" --sign "$identity" --entitlements build/entitlements.plist "$app"
codesign --verify --strict --deep "$app"
echo "built and signed $app $version ($bundle_id)${tangent:+, with tangent $("$app/Contents/MacOS/tangent" --version | cut -d' ' -f2) inside}"
echo "a macos source's sensor: $(pwd)/$app/Contents/MacOS/tangent-sensor"
