#!/bin/sh
# Build a local ad-hoc-signed macOS bundle using the system toolchain.
set -eu

desktop=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
destination="${1:-$desktop/build/DCNMC.app}"
scratch=${DCNMC_BUILD_DIR:-"$desktop/build/swift"}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
binary=$(swift build --package-path "$desktop" --scratch-path "$scratch" --configuration release --show-bin-path)
swift build --package-path "$desktop" --scratch-path "$scratch" --configuration release --product DCNMC
app="$work/DCNMC.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/DCNMC.iconset"
install -m 755 "$binary/DCNMC" "$app/Contents/MacOS/DCNMC"
cp "$desktop/Packaging/Info.plist" "$app/Contents/Info.plist"
if [ "${DCNMC_QEMU_LAB_BUILD:-0}" = "1" ]; then
    /usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier org.dcnmc.desktop.qemu-lab' "$app/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c 'Set :CFBundleName DCNMC QEMU Lab' "$app/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c 'Set :CFBundleDisplayName DCNMC QEMU Lab' "$app/Contents/Info.plist"
fi
if [ "${DCNMC_QEMU_LAB_BUILD:-0}" = "standalone" ]; then
    /usr/libexec/PlistBuddy -c 'Set :CFBundleIdentifier org.dcnmc.desktop.qemu-standalone' "$app/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c 'Set :CFBundleName DCNMC Standalone Lab' "$app/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c 'Set :CFBundleDisplayName DCNMC Standalone Lab' "$app/Contents/Info.plist"
fi
if [ -n "${DCNMC_QEMU_RUNTIME_BUNDLE:-}" ]; then
    ditto "$DCNMC_QEMU_RUNTIME_BUNDLE" "$app/Contents/Resources/QEMU"
fi
if [ -n "${DCNMC_QEMU_TEMPLATE_BUNDLE:-}" ]; then
    ditto "$DCNMC_QEMU_TEMPLATE_BUNDLE" "$app/Contents/Resources/QEMU-Appliance"
fi
cp "$desktop/Sources/DCNMC/Resources/gateway-probe.py" "$app/Contents/Resources/gateway-probe.py"
swift "$desktop/Packaging/Icon.swift" "$work/DCNMC.iconset"
/usr/bin/iconutil -c icns "$work/DCNMC.iconset" -o "$app/Contents/Resources/DCNMC.icns"
/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign "${DCNMC_SIGN_IDENTITY:--}" "$app"
/usr/bin/codesign --verify --strict "$app"
mkdir -p "$(dirname "$destination")"
if test -e "$destination"; then
    backup="$destination.previous-$(date +%Y%m%d-%H%M%S)"
    mv "$destination" "$backup"
    if ! ditto "$app" "$destination"; then
        mv "$backup" "$destination"
        exit 1
    fi
else
    ditto "$app" "$destination"
fi
# Finder tags on copied bundles can invalidate strict signature validation.
/usr/bin/xattr -d com.apple.FinderInfo "$destination" 2>/dev/null || true
/usr/bin/codesign --verify --strict "$destination"
printf '%s\n' "$destination"
