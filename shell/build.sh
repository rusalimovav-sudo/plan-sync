#!/bin/bash
# Unsigned device build (out/Viewer.ipa) and a simulator build (out/sim/Viewer.app), no Xcode project needed.
set -euo pipefail; cd "$(dirname "$0")"; O="$PWD/../out"; rm -rf "$O"; mkdir -p "$O/sim/Viewer.app" "$O/Payload/Viewer.app"; xcodebuild -version
make() { # sdk target app platform
  xcrun -sdk "$1" swiftc -O -parse-as-library -swift-version 5 -target "$2" App.swift -o "$3/Viewer"
  cp Info.plist "$3/Info.plist"; P=/usr/libexec/PlistBuddy
  $P -c "Add :CFBundleSupportedPlatforms array" -c "Add :CFBundleSupportedPlatforms:0 string $4" -c "Add :DTPlatformName string $1" \
     -c "Add :DTPlatformVersion string $(xcrun -sdk "$1" --show-sdk-version)" -c "Add :DTSDKName string $1$(xcrun -sdk "$1" --show-sdk-version)" "$3/Info.plist"
  xcrun actool Assets.xcassets --compile "$3" --platform "$1" --minimum-deployment-target 16.0 --app-icon AppIcon --output-partial-info-plist "$O/icon.plist" >/dev/null
  $P -c "Merge $O/icon.plist" "$3/Info.plist"; plutil -convert binary1 "$3/Info.plist"; codesign -f -s - "$3"; }
make iphoneos arm64-apple-ios16.0 "$O/Payload/Viewer.app" iPhoneOS
make iphonesimulator arm64-apple-ios16.0-simulator "$O/sim/Viewer.app" iPhoneSimulator
cd "$O"; zip -qry Viewer.ipa Payload; rm -rf Payload icon.plist; ls -la
