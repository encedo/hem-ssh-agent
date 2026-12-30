#!/usr/bin/env bash
# The Windows installer from a folder with the programs (build.sh's zip,
# unpacked), on any system with makensis (NSIS; MAKENSIS names another one):
#   setup.sh <amd64|arm64> <folder with the programs> <directory for the setup.exe>
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
arch=$1 bin=$(cd "$2" && pwd) out=$(cd "$3" && pwd)
version=$(sed -n 's/^version *= *"\(.*\)"/\1/p' "$here/../../Cargo.toml" | head -1)
name="hem-ssh-agent-$version-windows-$arch-setup.exe"
if command -v cygpath >/dev/null 2>&1; then
	bin=$(cygpath -w "$bin") out=$(cygpath -w "$out")\\
else
	out=$out/
fi
cd "$here"
"${MAKENSIS:-makensis}" -V2 "-DVERSION=$version" "-DARCH=$arch" "-DBIN=$bin" "-DOUT=$out$name" installer.nsi
echo "==> $name"
