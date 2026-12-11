#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
dest=${1:?Choose a new app bundle path}
test ! -e "$dest"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
app="$work/DCNMC Native Lab.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/Lab.iconset"
swiftc -O -emit-library -static -emit-module -module-name DesktopCore \
    "$root/../Sources/DesktopCore/Core.swift" -o "$work/libDesktopCore.a"
swiftc -O -parse-as-library "$root"/Sources/*.swift "$root/../Sources/DCNMC/Web.swift" \
    -I "$work" -L "$work" -lDesktopCore -o "$app/Contents/MacOS/DCNMCNativeLab"
cp "$root/Info.plist" "$app/Contents/Info.plist"
swift "$root/../Packaging/Icon.swift" "$work/Lab.iconset"
iconutil -c icns "$work/Lab.iconset" -o "$app/Contents/Resources/DCNMC.icns"
codesign --force --sign - --entitlements "$root/virtualization.entitlements" "$app"
codesign --verify --strict "$app"
ditto "$app" "$dest"
xattr -d com.apple.FinderInfo "$dest" 2>/dev/null || true
codesign --verify --strict "$dest"
printf '%s\n' "$dest"
