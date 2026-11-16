#!/bin/sh
# Generate WireGuard keys for the lab gateway and analyst peers and write ready configs.
#
# Usage (needs wg; the lab image has it):
#   docker run --rm -v "$PWD/network-lab/wireguard:/wg" vigil-lab/wireguard:0.1.0 sh /wg/gen-keys.sh /wg/keys
#
# Everything goes to the output directory (default network-lab/wireguard/keys/), which git
# ignores. The tracked gateway.conf and analyst.conf stay templates; never paste keys into them.
# Keys are never printed and never placed on a command line.

set -eu
umask 077

DIR=$(cd "$(dirname "$0")" && pwd)
OUTDIR="${1:-$DIR/keys}"

# Only a directory named keys (git-ignored) may receive key material; never the template directory.
if [ "$(basename "$OUTDIR")" != "keys" ]; then
    echo "refusing $OUTDIR: the output directory must be named keys" >&2
    exit 1
fi
command -v wg >/dev/null 2>&1 || { echo "wg not found; run inside vigil-lab/wireguard (see Usage)" >&2; exit 1; }
mkdir -p "$OUTDIR"

for name in gateway analyst; do
    wg genkey > "$OUTDIR/$name.key"
    wg pubkey < "$OUTDIR/$name.key" > "$OUTDIR/$name.pub"
done

# printf is a shell builtin, so the keys go into a mode 600 sed script, not into any argv.
script="$OUTDIR/.render.sed"
trap 'rm -f "$script"' EXIT
{
    printf 's|GATEWAY_PRIVATE_KEY_PLACEHOLDER|%s|\n' "$(cat "$OUTDIR/gateway.key")"
    printf 's|ANALYST_PRIVATE_KEY_PLACEHOLDER|%s|\n' "$(cat "$OUTDIR/analyst.key")"
    printf 's|GATEWAY_PUBLIC_KEY_PLACEHOLDER|%s|\n' "$(cat "$OUTDIR/gateway.pub")"
    printf 's|ANALYST_PUBLIC_KEY_PLACEHOLDER|%s|\n' "$(cat "$OUTDIR/analyst.pub")"
} > "$script"
sed -f "$script" "$DIR/gateway.conf" > "$OUTDIR/gateway.conf"
sed -f "$script" "$DIR/analyst.conf" > "$OUTDIR/analyst.conf"
rm -f "$script"

echo "Wrote keys and filled configs to $OUTDIR (mode 600). Rotation: network-lab/wireguard/rotation.md"
