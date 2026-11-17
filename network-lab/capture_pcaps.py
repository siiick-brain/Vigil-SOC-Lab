"""Capture the six teaching pcaps inside the isolated lab network.

Run from the repository root with the lab up:
    python network-lab/capture_pcaps.py [scenario ...]

Every server and client sits on the internal vigil-soc-lab network (no route out),
captures run in a lab container's network namespace, and the DNS server has no forwarder.
"""
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from simulate.common import validate_lab_target
from simulate.port_scan import PINNED_NMAP_IMAGE as NMAP
from tools.lab_docker import LAB_NETWORK as NETWORK
from tools.lab_docker import NETSHOOT, simulator_args

COREDNS = "coredns/coredns:1.15.0@sha256:0a9d8c8ddf34347eb59aad9a8784f0710de88d6d112726d11d271f9bc6daca26"
SERVER_IP, DNS_IP, CLIENT_IP = "172.30.0.50", "172.30.0.53", "172.30.0.51"
WEB01_IP, FIREWALL_IP = "172.30.0.20", "172.30.0.30"
OUT = ROOT / "network-lab" / "pcaps"
SERVER, DNS, OBSERVER = "vigil-netlab-server", "vigil-netlab-dns", "vigil-netlab-observer"
OBSERVER_IP = "172.30.0.56"
UNEXPECTED_SNI = "updates.unexpected.example"
# Authoritative for vigil.test only. No forward plugin, so unknown names never leave the lab.
COREFILE = "vigil.test:53 {\n    file /etc/coredns/db.vigil.test\n    log\n}\n"
# The SOA record lets the server answer NXDOMAIN for names that do not exist.
ZONE = (
    "$ORIGIN vigil.test.\n"
    "@ 60 IN SOA ns.vigil.test. admin.vigil.test. 1 60 60 600 60\n"
    "@ 60 IN NS ns.vigil.test.\n"
    f"ns 60 IN A {DNS_IP}\n"
    f"web01 60 IN A {WEB01_IP}\n"
    "db01 60 IN A 172.30.0.21\n"
)


def check_targets(addresses: list[str]) -> None:
    for address in addresses:
        validate_lab_target(address)


def docker(*args: str, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check, env=env)


def client(*command: str, image: str = NETSHOOT, extra: tuple[str, ...] = (),
           env: dict[str, str] | None = None) -> None:
    docker("run", "--rm", "--network", NETWORK, "--ip", CLIENT_IP, *extra, image, *command, env=env)


def capture(name: str, namespace: str, bpf: str, traffic, limit: int = 300) -> Path:
    """Run tcpdump in another container's namespace while traffic() runs."""
    pcap = OUT / f"{name}.pcap"
    pcap.unlink(missing_ok=True)
    cap = f"vigil-netlab-cap-{name}"
    docker("rm", "-f", cap, check=False)
    docker("run", "-d", "--name", cap, "--network", f"container:{namespace}", "-v", f"{OUT}:/out",
           NETSHOOT, "tcpdump", "-i", "eth0", "-U", "-c", str(limit), "-w", f"/out/{name}.pcap", bpf)
    try:
        time.sleep(3)
        traffic()
        time.sleep(3)
    finally:
        docker("stop", "-t", "5", cap, check=False)
        docker("rm", "-f", cap, check=False)
    return pcap


def tcp_handshake() -> None:
    docker("exec", "-d", SERVER, "sh", "-c", "nc -l -p 9000 > /dev/null")
    time.sleep(1)
    client("sh", "-c", f"printf 'hello lab\\n' | nc -N {SERVER_IP} 9000")


def tcp_retransmission() -> None:
    # Drop every second inbound segment so the client has to retransmit.
    docker("exec", SERVER, "iptables", "-A", "INPUT", "-p", "tcp", "--dport", "9001", "-m", "statistic",
           "--mode", "nth", "--every", "2", "--packet", "1", "-j", "DROP")
    docker("exec", "-d", SERVER, "sh", "-c", "nc -l -p 9001 > /dev/null")
    time.sleep(1)
    try:
        # Segmentation offload would send the data as one large segment; turn it off so segments get dropped.
        client("sh", "-c", f"ethtool -K eth0 tso off gso off; head -c 6000 /dev/zero | nc -N -w 20 {SERVER_IP} 9001",
               extra=("--cap-add", "NET_ADMIN"))
    finally:
        docker("exec", SERVER, "iptables", "-F", "INPUT", check=False)


def dns() -> None:
    client("sh", "-c", f"dig +tries=1 @{DNS_IP} web01.vigil.test A; dig +tries=1 @{DNS_IP} nonexistent.vigil.test A")


def tls13_handshake_server() -> None:
    docker("exec", SERVER, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
           "-nodes", "-subj", "/CN=server.vigil.test", "-days", "1", "-keyout", "/tmp/lab.key", "-out", "/tmp/lab.crt")
    docker("exec", "-d", SERVER, "openssl", "s_server", "-accept", "8443", "-tls1_3", "-quiet", "-naccept", "1",
           "-cert", "/tmp/lab.crt", "-key", "/tmp/lab.key")
    time.sleep(2)


def tls13_handshake() -> None:
    tls13_handshake_server()
    client("sh", "-c", f"echo | openssl s_client -connect {SERVER_IP}:8443 -tls1_3 -servername server.vigil.test")


def ssh_failures() -> None:
    mounts, env = simulator_args()  # repository without .env; the SSH password passed by name
    client("simulate.ssh_brute_force", "--attempts", "3", image="vigil-lab/simulator:0.1.0",
           extra=tuple(mounts), env=env)


def port_scan() -> None:
    client("-sT", "-Pn", "-p", "21-25,80,443,8080", FIREWALL_IP, image=NMAP)


def detections() -> None:
    """Traffic for the Zeek rules: twelve NXDOMAIN answers in a row, then TLS to an unexpected name."""
    tls13_handshake_server()
    names = " ".join(f"host{i}.nxtest.vigil.test" for i in range(1, 13))
    docker("exec", OBSERVER, "sh", "-c",
           f"for n in {names}; do dig +tries=1 +time=1 @{DNS_IP} $n A > /dev/null; done; "
           f"echo | openssl s_client -connect {SERVER_IP}:8443 -tls1_3 -servername {UNEXPECTED_SNI} > /dev/null 2>&1; true")  # noqa: E501 (verbatim command or sample)


# name -> (namespace container, capture filter, traffic)
SCENARIOS = {
    "tcp-handshake": (SERVER, "tcp port 9000", tcp_handshake),
    "tcp-retransmission": (SERVER, "tcp port 9001", tcp_retransmission),
    "dns": (DNS, "udp port 53", dns),
    "tls13-handshake": (SERVER, "tcp port 8443", tls13_handshake),
    "ssh-failures": ("vigil-soc-lab-web01-1", f"tcp port 22 and host {CLIENT_IP}", ssh_failures),
    "port-scan": ("vigil-soc-lab-firewall-1", f"host {CLIENT_IP}", port_scan),
    "detections": (OBSERVER, "udp port 53 or tcp port 8443", detections),
}
TEACHING = list(SCENARIOS)[:6]


def main(names: list[str]) -> int:
    unknown = [n for n in names if n not in SCENARIOS]
    if unknown:
        raise SystemExit(f"unknown scenario: {', '.join(unknown)}")
    check_targets([SERVER_IP, DNS_IP, CLIENT_IP, OBSERVER_IP, WEB01_IP, FIREWALL_IP])
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        corefile = Path(tmp) / "Corefile"
        corefile.write_text(COREFILE, encoding="utf-8")
        (Path(tmp) / "db.vigil.test").write_text(ZONE, encoding="utf-8")
        docker("rm", "-f", SERVER, DNS, OBSERVER, check=False)
        docker("run", "-d", "--name", OBSERVER, "--network", NETWORK, "--ip", OBSERVER_IP, NETSHOOT,
               "sleep", "infinity")
        docker("run", "-d", "--name", SERVER, "--network", NETWORK, "--ip", SERVER_IP, "--cap-add", "NET_ADMIN",
               NETSHOOT, "sleep", "infinity")
        docker("run", "-d", "--name", DNS, "--network", NETWORK, "--ip", DNS_IP, "-v", f"{tmp}:/etc/coredns:ro",
               COREDNS, "-conf", "/etc/coredns/Corefile")
        try:
            for name in names or list(SCENARIOS):
                namespace, bpf, traffic = SCENARIOS[name]
                pcap = capture(name, namespace, bpf, traffic)
                print(f"{name}: {pcap.relative_to(ROOT)} {pcap.stat().st_size if pcap.exists() else 0} bytes")
        finally:
            docker("rm", "-f", SERVER, DNS, OBSERVER, check=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
