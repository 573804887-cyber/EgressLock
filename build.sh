#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"

stage=$(mktemp -d "${TMPDIR:-/tmp}/egresslockbuild.XXXXXXXX")
trap 'rm -rf "$stage"' EXIT

name="EgressLock.app"
version=$(/usr/bin/plutil -extract CFBundleShortVersionString raw Info.plist)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
archive="EgressLock-$version.zip"
app="$stage/$name"
bin="$app/Contents/MacOS/EgressLock"
resources="$app/Contents/Resources"
daemon_res="$resources/Daemon"

SINGBOX_VERSION="1.14.11"
PINNED_TARBALL_SHA256="d0a70b99f597a6c8fdda1e74f3d378f534dea04c2ca43517f25717545b33f01a"
PINNED_SINGBOX_SHA256="80e165694161a24acdd538dfe456a8036f19fbb4f19d3e62dbc6860a9dd05e6d"
SINGBOX_URL="https://github.com/SagerNet/sing-box/releases/download/v${SINGBOX_VERSION}/sing-box-${SINGBOX_VERSION}-darwin-arm64.tar.gz"

# Locate or fetch verified official sing-box binary
SINGBOX_SRC="${SINGBOX_BIN:-Vendor/sing-box/sing-box}"
if [[ ! -f "$SINGBOX_SRC" ]]; then
    echo "Vendor/sing-box/sing-box not found; downloading official sing-box v${SINGBOX_VERSION} (darwin-arm64)..."
    mkdir -p Vendor/sing-box
    tarball="$stage/sing-box.tar.gz"
    /usr/bin/curl -fSL "$SINGBOX_URL" -o "$tarball"
    tb_sha=$(/usr/bin/shasum -a 256 "$tarball" | /usr/bin/cut -d ' ' -f 1)
    if [[ "$tb_sha" != "$PINNED_TARBALL_SHA256" ]]; then
        echo "ERROR: sing-box tarball SHA-256 mismatch ($tb_sha)" >&2
        exit 1
    fi
    /usr/bin/tar -xzf "$tarball" -C "$stage"
    cp "$stage/sing-box-${SINGBOX_VERSION}-darwin-arm64/sing-box" Vendor/sing-box/sing-box
    chmod 0755 Vendor/sing-box/sing-box
    SINGBOX_SRC="Vendor/sing-box/sing-box"
fi

actual_sb=$(/usr/bin/shasum -a 256 "$SINGBOX_SRC" | /usr/bin/cut -d ' ' -f 1)
if [[ "$actual_sb" != "$PINNED_SINGBOX_SHA256" ]]; then
    echo "ERROR: sing-box binary SHA-256 mismatch ($actual_sb != $PINNED_SINGBOX_SHA256)" >&2
    exit 1
fi

mkdir -p "$daemon_res" "$app/Contents/MacOS" Release
cp -X Info.plist "$app/Contents/"

# Procedurally render crisp macOS AppIcon.icns directly from Artwork/GenerateIcon.swift
/usr/bin/swiftc -parse-as-library -module-cache-path "$stage/modules" \
    Artwork/GenerateIcon.swift -o "$stage/generate-icon"
"$stage/generate-icon" "$resources/AppIcon.icns"

# Compile native N1-v2 daemon helpers (arm64, strict warnings)
/usr/bin/clang -std=c17 -D_DARWIN_C_SOURCE -arch arm64 -O2 -Wall -Wextra -Werror \
    Daemon/egress_launch.c -o "$daemon_res/egress-launch"
/usr/bin/clang -std=c17 -D_DARWIN_C_SOURCE -arch arm64 -O2 -Wall -Wextra -Werror \
    Daemon/egress_probe.c -o "$daemon_res/egress-probe"

cp -X "$SINGBOX_SRC" "$daemon_res/sing-box"
cp -X Daemon/egresslockd.py "$daemon_res/egresslockd.py"
cp -X Daemon/install-daemon.sh "$daemon_res/install-daemon.sh"
cp -X Daemon/uninstall-daemon.sh "$daemon_res/uninstall-daemon.sh"
chmod 0755 "$daemon_res/sing-box" "$daemon_res/egress-launch" "$daemon_res/egress-probe" \
           "$daemon_res/install-daemon.sh" "$daemon_res/uninstall-daemon.sh"
chmod 0644 "$daemon_res/egresslockd.py"

# Sign helper binaries BEFORE computing Manifest.swift SHA-256 digests
/usr/bin/codesign --force --sign - "$daemon_res/egress-launch"
/usr/bin/codesign --force --sign - "$daemon_res/egress-probe"

# Generate SHA-256 manifest verified before any privileged install
{
    echo 'let embeddedDaemonFiles: [String: String] = ['
    for file in "$daemon_res"/*; do
        sum=$(/usr/bin/shasum -a 256 "$file" | /usr/bin/cut -d ' ' -f 1)
        printf '    "%s": "%s",\n' "$(basename "$file")" "$sum"
    done
    echo ']'
} > "$stage/Manifest.swift"

/usr/bin/plutil -lint "$app/Contents/Info.plist"
/usr/bin/swiftc -module-cache-path "$stage/modules" -swift-version 5 -O \
    -target arm64-apple-macosx14.0 \
    Sources/*.swift "$stage/Manifest.swift" -o "$bin"

/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --strict "$app"

# Run embedded unit tests & optional Claude Desktop compatibility check
"$bin" --unit
if [[ "${SKIP_CLAUDE_CHECK:-0}" != "1" && -d "/Applications/Claude.app" ]]; then
    "$bin" --check-update
fi

# Package clean ZIP (stripped of iCloud/Finder xattrs) and extract to Release/
/usr/bin/ditto --norsrc -c -k --keepParent "$app" "$stage/$archive"
/usr/bin/ditto -x -k "$stage/$archive" "$stage/check"
/usr/bin/codesign --verify --strict "$stage/check/$name"
"$stage/check/$name/Contents/MacOS/EgressLock" --unit

rm -rf "Release/$name"
cp -X "$stage/$archive" Release/
/usr/bin/ditto -x -k "Release/$archive" Release/
(cd Release && /usr/bin/shasum -a 256 "$archive" > "SHA256-$version.txt")
echo "BUILD OK: Release/$name & Release/$archive"
