#!/bin/sh
# Builds the Linux bundle: target/dist/hem-ssh-agent-<version>-linux-<amd64|arm64>.tar.gz
# (and, where dpkg-deb is, a .deb - at the end)
# with both programs, the menu entry, the icon and install.sh / uninstall.sh.
# Needs cargo, go, gcc and the GL, X11 and Wayland headers Fyne's GLFW builds
# both its backends against (Debian/Ubuntu: libgl1-mesa-dev xorg-dev
# libxxf86vm-dev libwayland-dev libxkbcommon-dev wayland-protocols - as CI).
#
# Both halves are stamped with the same build (<version>+<commit>): the agent
# refuses a token from a window of another build (src/control.rs).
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

# amd64 or arm64 - the architecture rustc builds for here, named as Go names
# it, so the bundles of every platform are named alike. No cross build: run
# this on the kind of machine the bundle is for (ARCH, when set, must agree).
host=$(rustc -vV | sed -n 's/^host: //p')
case "$host" in
x86_64-*) arch=amd64 ;;
aarch64-*) arch=arm64 ;;
*) echo "no bundle for $host" >&2; exit 1 ;;
esac
if [ -n "${ARCH:-}" ] && [ "$ARCH" != "$arch" ]; then
	echo "ARCH=$ARCH, but this machine builds $arch ($host)" >&2
	exit 1
fi

echo "==> agent $build ($arch)"
HEM_SSH_AGENT_COMMIT="$commit" cargo build --release --manifest-path "$root/Cargo.toml"
echo "==> window $build ($arch)"
(cd "$root/gui" && CGO_ENABLED=1 GOARCH=$arch go build -trimpath -tags migrated_fynedo \
	-ldflags "-s -w -X main.version=$build" -o "$root/target/release/hem-ssh-agent-gui" .)

name="hem-ssh-agent-$version-linux-$arch"
stage="$root/target/dist/$name"
rm -rf "$stage"
mkdir -p "$stage"
cp "$root/target/release/hem-ssh-agent" "$root/target/release/hem-ssh-agent-gui" "$stage/"
cp "$here/install.sh" "$here/uninstall.sh" "$here/hem-ssh-agent.desktop" "$root/gui/icon.svg" \
	"$root/README.md" "$root/LICENSE" "$stage/"
tar -C "$root/target/dist" -czf "$root/target/dist/$name.tar.gz" "$name"
echo "==> target/dist/$name.tar.gz"

# The command line alone, no window.
cli="hem-ssh-agent-cli-$version-linux-$arch"
rm -rf "$root/target/dist/$cli"
mkdir -p "$root/target/dist/$cli"
cp "$root/target/release/hem-ssh-agent" "$root/README.md" "$root/LICENSE" "$root/target/dist/$cli/"
tar -C "$root/target/dist" -czf "$root/target/dist/$cli.tar.gz" "$cli"
echo "==> target/dist/$cli.tar.gz"

# A .deb of the bundle (Debian, Ubuntu), when dpkg-deb is here - as CI's
# runners: target/dist/hem-ssh-agent_<debver>_<arch>.deb with both programs
# in /usr/bin, the menu entry and the icon. The version: 0.1.0 for a release
# commit, 0.1.0+<commit> otherwise (sorts after the release, as a later build
# should). Depends: the packages that hold the libraries the two programs
# link (ldd, dpkg -S on this machine), so a window that needs GL and X11
# brings them in.
if command -v dpkg-deb >/dev/null 2>&1 && command -v dpkg >/dev/null 2>&1; then
	debver="$version+$commit"
	if git -C "$root" describe --exact-match --tags HEAD >/dev/null 2>&1; then
		debver="$version"
	fi
	debver=$(printf '%s' "$debver" | sed 's/-dirty$/.dirty/')
	deps=$(for b in "$root/target/release/hem-ssh-agent" "$root/target/release/hem-ssh-agent-gui"; do
		ldd "$b" | awk '/=> \//{print $3}'
	done | sort -u | while read -r lib; do
		dpkg -S "$(readlink -f "$lib")" 2>/dev/null || dpkg -S "$lib" 2>/dev/null || true
	done | cut -d: -f1 | sort -u | paste -sd, - | sed 's/,/, /g')
	[ -n "$deps" ] || { echo "no package found for the libraries the programs link" >&2; exit 1; }
	pkg="$root/target/dist/deb-$arch"
	rm -rf "$pkg"
	install -Dm755 "$root/target/release/hem-ssh-agent" "$pkg/usr/bin/hem-ssh-agent"
	install -Dm755 "$root/target/release/hem-ssh-agent-gui" "$pkg/usr/bin/hem-ssh-agent-gui"
	install -Dm644 "$root/gui/icon.svg" "$pkg/usr/share/icons/hicolor/scalable/apps/hem-ssh-agent.svg"
	install -d "$pkg/usr/share/applications"
	sed 's|^Exec=.*|Exec=/usr/bin/hem-ssh-agent-gui|' "$here/hem-ssh-agent.desktop" \
		> "$pkg/usr/share/applications/hem-ssh-agent.desktop"
	chmod 644 "$pkg/usr/share/applications/hem-ssh-agent.desktop"
	install -Dm644 "$root/LICENSE" "$pkg/usr/share/doc/hem-ssh-agent/copyright"
	install -Dm644 "$root/README.md" "$pkg/usr/share/doc/hem-ssh-agent/README.md"
	mkdir -p "$pkg/DEBIAN"
	cat > "$pkg/DEBIAN/control" <<CONTROL
Package: hem-ssh-agent
Version: $debver
Section: net
Priority: optional
Architecture: $arch
Maintainer: Krzysztof Rutecki <krzysztof@encedo.com>
Depends: $deps
Description: SSH agent whose keys never leave the Encedo HEM
 ssh and git sign with keys made inside an Encedo HEM: Ed25519, and
 post-quantum ML-DSA-44 + Ed25519 pairs (OpenSSH 10.4 and later). The
 phone or the HEM password approves. A window in the menu sets it up.
CONTROL
	deb="$root/target/dist/hem-ssh-agent_${debver}_$arch.deb"
	dpkg-deb --root-owner-group --build "$pkg" "$deb" >/dev/null
	rm -rf "$pkg"
	dpkg-deb --info "$deb" | sed -n 's/^ \(Version\|Depends\):/  \1:/p'
	echo "==> ${deb#"$root"/}"
fi
