# The Homebrew cask a release puts in the tap as Casks/tangent.rb
# (.github/workflows/sensor.yml), with VERSION and SHA256 written in:
#
#   brew install --cask ethanblackburn/tangent/tangent
#
# It downloads the release's Tangent.dmg, puts Tangent.app in /Applications
# and links the `tangent` inside it onto the PATH.
cask "tangent" do
  version "VERSION"
  sha256 "SHA256"

  url "https://github.com/EthanBlackburn/tangent/releases/download/v#{version}/Tangent.dmg"
  name "Tangent"
  desc "Flags break-ins by having a language model read what programs run and open"
  homepage "https://github.com/EthanBlackburn/tangent"

  depends_on macos: :sonoma

  app "Tangent.app"
  binary "#{appdir}/Tangent.app/Contents/MacOS/tangent"

  # The app takes its background jobs back from macOS while it is still
  # there to ask: an app that is deleted first leaves them registered.
  uninstall_preflight_steps do
    run "Tangent.app/Contents/MacOS/tangent-sensor",
        args:         %w[service unregister watch sensor app],
        base:         :appdir,
        must_succeed: false
  end

  uninstall quit: "com.ethanblackburn.tangent.sensor"

  zap trash: [
    "~/.cache/tangent",
    "~/.local/share/tangent",
  ]
end
