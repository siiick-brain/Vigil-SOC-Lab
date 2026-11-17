"""Bring up a two-peer WireGuard tunnel inside the lab network and record what happened.

Run from the repository root with the lab up:
    docker build -t vigil-lab/wireguard:0.1.0 network-lab/wireguard
    python network-lab/wireguard/run_tunnel.py

Keys are generated inside throwaway containers, passed to wg by file and never printed.
The output (public keys, handshake, ping, routes, MTU) goes to artifacts/network/wireguard-run.txt.
"""
import re
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from simulate.common import validate_lab_target  # noqa: E402

IMAGE = "vigil-lab/wireguard:0.1.0"
NETWORK = "vigil-soc-lab"
GATEWAY_IP, ANALYST_IP = "172.30.0.60", "172.30.0.61"
GATEWAY_TUNNEL_IP, ANALYST_TUNNEL_IP = "10.100.0.1", "10.100.0.2"
PROTECTED_NET, PROTECTED_IP = "10.200.0.0/24", "10.200.0.1"
GATEWAY, ANALYST = "vigil-wg-gateway", "vigil-wg-analyst"
OUT = ROOT / "artifacts" / "network" / "wireguard-run.txt"


def sh(container: str, command: str) -> str:
    result = subprocess.run(["docker", "exec", container, "sh", "-c", command],
                            capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise RuntimeError(f"{container}: {command.split()[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


KEY = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{8})[A-Za-z0-9+/]{34}[AEIMQUYcgkosw480]=")


def shorten_keys(text: str) -> str:
    """Keep the first 8 characters of each key: enough to see a key changed, nothing a scanner flags."""
    return KEY.sub(r"\1...", text)


def new_key(container: str) -> str:
    """Write a fresh private key to /tmp/wg.key in the container and return only its public key."""
    return sh(container, "umask 077; wg genkey > /tmp/wg.key; wg pubkey < /tmp/wg.key")


def main() -> int:
    for address in (GATEWAY_IP, ANALYST_IP):
        validate_lab_target(address)
    log = [f"== recorded {datetime.now(UTC).isoformat(timespec='seconds')}"]
    subprocess.run(["docker", "rm", "-f", GATEWAY, ANALYST], capture_output=True, check=False)
    try:
        for name, ip in ((GATEWAY, GATEWAY_IP), (ANALYST, ANALYST_IP)):
            subprocess.run(["docker", "run", "-d", "--name", name, "--network", NETWORK, "--ip", ip,
                            "--cap-add", "NET_ADMIN", IMAGE], check=True, capture_output=True)
        gw_pub, an_pub = new_key(GATEWAY), new_key(ANALYST)
        # Gateway: tunnel address plus a protected network on a dummy interface behind it.
        sh(GATEWAY, "ip link add wg0 type wireguard && "
                    f"wg set wg0 private-key /tmp/wg.key listen-port 51820 peer {an_pub} allowed-ips {ANALYST_TUNNEL_IP}/32 && "  # noqa: E501 (verbatim command or sample)
                    f"ip addr add {GATEWAY_TUNNEL_IP}/24 dev wg0 && ip link set wg0 mtu 1420 up && "
                    f"ip link add dummy0 type dummy && ip addr add {PROTECTED_IP}/24 dev dummy0 && ip link set dummy0 up")  # noqa: E501 (verbatim command or sample)
        # Analyst: split tunnel. Only the gateway tunnel address and the protected network use wg0.
        sh(ANALYST, "ip link add wg0 type wireguard && "
                    f"wg set wg0 private-key /tmp/wg.key peer {gw_pub} endpoint {GATEWAY_IP}:51820 "
                    f"allowed-ips {GATEWAY_TUNNEL_IP}/32,{PROTECTED_NET} persistent-keepalive 25 && "
                    f"ip addr add {ANALYST_TUNNEL_IP}/24 dev wg0 && ip link set wg0 mtu 1420 up && "
                    f"ip route add {PROTECTED_NET} dev wg0")
        log += ["== ping through the tunnel", sh(ANALYST, f"ping -c 3 -W 2 {PROTECTED_IP}")]
        log += ["== wg show (analyst)", sh(ANALYST, "wg show wg0")]
        log += ["== split tunnel routes (analyst)",
                sh(ANALYST, f"ip route get {PROTECTED_IP}"), sh(ANALYST, "ip route get 172.30.0.20")]
        log += ["== interface (analyst)", sh(ANALYST, "ip link show wg0")]

        # Rotation: new analyst key, gateway swaps the peer entry, then the tunnel must work again.
        old_pub = an_pub
        an_pub = new_key(ANALYST)
        sh(ANALYST, "wg set wg0 private-key /tmp/wg.key")
        sh(GATEWAY, f"wg set wg0 peer {old_pub} remove && wg set wg0 peer {an_pub} allowed-ips {ANALYST_TUNNEL_IP}/32")
        time.sleep(1)
        log += ["== rotated analyst key; ping after rotation", sh(ANALYST, f"ping -c 3 -W 2 {PROTECTED_IP}")]
        log += ["== wg show after rotation (gateway)", sh(GATEWAY, "wg show wg0")]
        if old_pub in sh(GATEWAY, "wg show wg0 peers"):
            raise RuntimeError("old analyst key is still a gateway peer after rotation")
    finally:
        subprocess.run(["docker", "rm", "-f", GATEWAY, ANALYST], capture_output=True, check=False)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(shorten_keys("\n".join(log)) + "\n", encoding="utf-8")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
