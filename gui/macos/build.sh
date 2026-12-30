#!/bin/sh
# Builds the macOS bundle (Xcode command line tools, cargo, go):
# target/dist/hem-ssh-agent-<version>-macos-<amd64|arm64>.dmg with
# "HEM SSH agent.app" (the window and the agent in Contents/MacOS: the window
# starts the agent beside it), and the folder of the same name with the app
# and install.sh / uninstall.sh, for this Mac.
#
# Both halves are stamped with the same build (<version>+<commit>): the agent
# refuses a token from a window of another build (src/control.rs). The app is
# signed ad hoc here; release.yml signs it with the Developer ID and notarizes
# it (docs/RELEASING.md). An ad hoc copy from another Mac needs
# `xattr -dr com.apple.quarantine`.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/../.." && pwd)
version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
gui_version=$(sed -n 's/^var version = "\(.*\)"/\1/p' "$root/gui/ipc.go")
if [ "$version" != "$gui_version" ]; then
	echo "Cargo.toml says $version, gui/ipc.go says $gui_version" >&2
	exit 1
fi
commit=$(git -C "$root" rev-parse --short HEAD)
[ -z "$(git -C "$root" status --porcelain --untracked-files=no)" ] || commit="$commit-dirty"
build="$version+$commit"

# ARCH=amd64 or arm64, on either Mac (default: this Mac's): Apple's clang
# carries both, so ARCH picks the agent's Rust target (`rustup target add` it
# once) and the window's GOARCH.
case "${ARCH:-$(uname -m)}" in
amd64 | x86_64) arch=amd64 triple=x86_64-apple-darwin ;;
arm64 | aarch64) arch=arm64 triple=aarch64-apple-darwin ;;
*) echo "ARCH must be amd64 or arm64" >&2; exit 1 ;;
esac
out="$root/target/$triple/release"
# What the programs ask for: the oldest macOS this Go runs on; without it, the
# macOS they were built on. The app itself says 27.0 (Info.plist.in), which
# GitHub's runners (macOS 26) do not have, and they run the programs to try them.
export MACOSX_DEPLOYMENT_TARGET=13.0
export CGO_CFLAGS="-O2 -g -mmacosx-version-min=13.0" CGO_LDFLAGS="-mmacosx-version-min=13.0"

echo "==> agent $build ($arch)"
HEM_SSH_AGENT_COMMIT="$commit" cargo build --release --target "$triple" --manifest-path "$root/Cargo.toml"
echo "==> window $build ($arch)"
(cd "$root/gui" && CGO_ENABLED=1 GOARCH=$arch go build -trimpath -tags migrated_fynedo \
	-ldflags "-s -w -X main.version=$build" -o "$out/hem-ssh-agent-gui" .)

name="hem-ssh-agent-$version-macos-$arch"
stage="$root/target/dist/$name"
app="$stage/HEM SSH agent.app"
rm -rf "$stage"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$out/hem-ssh-agent-gui" "$out/hem-ssh-agent" "$app/Contents/MacOS/"
sed -e "s/@VERSION@/$version/" -e "s/@BUILD@/$build/" "$here/Info.plist.in" > "$app/Contents/Info.plist"

# icon.icns from the 1024 px icon.
iconset="$root/target/dist/icon.iconset"
rm -rf "$iconset"
mkdir -p "$iconset"
for s in 16 32 128 256 512; do
	sips -z $s $s "$root/gui/icon.png" --out "$iconset/icon_${s}x${s}.png" >/dev/null
	sips -z $((s * 2)) $((s * 2)) "$root/gui/icon.png" --out "$iconset/icon_${s}x${s}@2x.png" >/dev/null
done
iconutil -c icns "$iconset" -o "$app/Contents/Resources/icon.icns"
rm -rf "$iconset"

codesign --force --deep --sign - "$app"

cp "$here/install.sh" "$here/uninstall.sh" "$root/README.md" "$root/LICENSE" "$stage/"
"$here/dmg.sh" "$app" "$root/target/dist/$name.dmg"
echo "==> target/dist/$name.dmg"

# The command line alone, no window.
cli="hem-ssh-agent-cli-$version-macos-$arch"
rm -rf "$root/target/dist/$cli"
mkdir -p "$root/target/dist/$cli"
cp "$out/hem-ssh-agent" "$root/README.md" "$root/LICENSE" "$root/target/dist/$cli/"
tar -C "$root/target/dist" -czf "$root/target/dist/$cli.tar.gz" "$cli"
echo "==> target/dist/$cli.tar.gz"
