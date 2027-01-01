#!/bin/sh
# The command line against a HEM: keys, pubkey, run without kid2, lock.
# Needs HEM_URL, HEM_PASSWORD and the keys gui's LiveKeys test keeps there.
# Nothing is made or changed on the HEM; the configuration and the sockets are
# in a directory of its own.
set -eu
: "${HEM_URL:?}" "${HEM_PASSWORD:?}"
cargo build --bin hem-ssh-agent
bin="$PWD/target/debug/hem-ssh-agent"
dir=$(mktemp -d)
agent=
trap '[ -z "$agent" ] || kill "$agent" 2>/dev/null || true; rm -rf "$dir"' EXIT
export XDG_CONFIG_HOME="$dir"

"$bin" keys | tee "$dir/keys"
mkdir "$dir/hem-ssh-agent"
conf="$dir/hem-ssh-agent/config.toml"
printf 'url = "%s"\nauth = "password"\n' "$HEM_URL" > "$conf"
n=0
for kid in $(sed -n 's/^\([0-9a-f]*\)  hem-ssh-agent-gui live PQC.*/\1/p' "$dir/keys"); do
  printf '[[key]]\nkid = "%s"\npubkey = "%s"\n' "$kid" "$("$bin" pubkey --kid "$kid")" >> "$conf"
  n=$((n + 1))
done
[ "$n" -eq 2 ] || { echo "expected the 2 post-quantum test keys, got $n" >&2; exit 1; }

"$bin" run --login --listen "$dir/agent.sock" --control "$dir/control.sock" 2> "$dir/log" &
agent=$!
i=0
until [ -S "$dir/control.sock" ]; do
  i=$((i + 1))
  if [ "$i" -gt 60 ] || ! kill -0 "$agent" 2>/dev/null; then cat "$dir/log" >&2; exit 1; fi
  sleep 1
done
[ "$(grep -cE 'key [0-9a-f]{32}\+[0-9a-f]{32}: ssh-mldsa' "$dir/log")" -eq 2 ] || { cat "$dir/log" >&2; exit 1; }
"$bin" lock --control "$dir/control.sock"
echo "command line: ok"
