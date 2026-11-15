#!/bin/sh
# Runs each line of ufw-policy.txt through "ufw --dry-run", which prints the rules ufw
# would install without changing the host. Run inside a throwaway container:
#   docker run --rm -v "$PWD/network-lab/firewall:/fw:ro" debian:bookworm-20261027-slim@sha256:99c0b25c46d0214d5a2091092e7908907dcaecd6a962cde0ac700acee222b6f3 sh /fw/validate-ufw.sh
set -eu
apt-get update -qq >/dev/null && apt-get install -y -qq ufw >/dev/null
grep -v '^#' /fw/ufw-policy.txt | grep -v '^$' | while read -r rule; do
    echo "== ufw --dry-run $rule"
    # shellcheck disable=SC2086
    ufw --dry-run $rule
done
