#!/bin/sh
# Start only the pinned Wazuh manager with the lab rules and decoders, run tests/test_rules.py
# against its logtest API, then remove the container. Used by CI; also runs on a lab host.
#   sh scripts/ci-rule-tests.sh
# The API password is generated per run, passed to the container and the tests through the
# environment, and never printed. No indexer, agents or lab network are started.
set -eu

cd "$(dirname "$0")/.."
ROOT=$(pwd -W 2>/dev/null || pwd)   # a Windows path under Git Bash, so Docker Desktop can mount it
IMAGE=$(sed -n 's/^ *image: *\(wazuh\/wazuh-manager:[^ ]*\)$/\1/p' lab/compose.yml | head -n 1)
NAME=vigil-ci-manager
PORT=${VIGIL_CI_API_PORT:-55100}
[ -n "$IMAGE" ] || { echo "manager image not found in lab/compose.yml" >&2; exit 1; }

# Wazuh requires upper and lower case letters, a digit and a symbol in API passwords.
WAZUH_API_PASSWORD="Ci$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n').9Z"
API_PASSWORD=$WAZUH_API_PASSWORD   # docker reads it by name, so the value stays off the command line
export WAZUH_API_PASSWORD API_PASSWORD
export WAZUH_API_URL="https://127.0.0.1:$PORT"
export VIGIL_REQUIRE_LOGTEST=1      # the rule tests fail instead of skipping if the API cannot be used
if [ -n "${GITHUB_ACTIONS:-}" ]; then
  echo "::add-mask::$WAZUH_API_PASSWORD"   # GitHub hides the value if anything ever prints it
fi

docker rm -f "$NAME" >/dev/null 2>&1 || true
trap 'docker rm -f "$NAME" >/dev/null 2>&1 || true' EXIT

MSYS_NO_PATHCONV=1 docker run -d --name "$NAME" -p "127.0.0.1:$PORT:55000" \
  -e API_USERNAME=wazuh-wui -e API_PASSWORD \
  -v "$ROOT/wazuh/rules:/var/ossec/etc/rules:ro" \
  -v "$ROOT/wazuh/decoders:/var/ossec/etc/decoders:ro" \
  -v "$ROOT/tools/configure_ingestion.py:/opt/vigil/configure_ingestion.py:ro" \
  -v "$ROOT/wazuh:/opt/vigil/wazuh:ro" \
  --entrypoint /bin/sh "$IMAGE" -c '
    set -eu
    mkdir -p /var/ossec/var/multigroups
    python3 /opt/vigil/configure_ingestion.py --config /var/ossec/etc/ossec.conf --firewall-ip 172.30.0.30
    python3 /opt/vigil/configure_ingestion.py --api-config /var/ossec/api/configuration/api.yaml
    exec /init' >/dev/null

echo "waiting for the manager API on 127.0.0.1:$PORT"
i=0
# curl reads the credentials from stdin (printf is a shell builtin), not from its arguments.
until printf 'user = "wazuh-wui:%s"\n' "$WAZUH_API_PASSWORD" | curl -sk -K - -o /dev/null -w '%{http_code}' \
      -X POST "$WAZUH_API_URL/security/user/authenticate" 2>/dev/null | grep -q 200; do
  i=$((i + 1))
  if [ "$i" -gt 60 ]; then
    echo "manager API did not come up within 5 minutes" >&2
    docker logs --tail 40 "$NAME" >&2
    exit 1
  fi
  sleep 5
done

# The integration runs under the manager's bundled Python; make sure that interpreter can import it.
MSYS_NO_PATHCONV=1 docker exec -w /opt/vigil "$NAME" /var/ossec/framework/python/bin/python3 \
  -c "import wazuh.integrations.router" && echo "integration imports under the manager's bundled Python"

python -m pytest -q -p no:cacheprovider tests/test_rules.py
