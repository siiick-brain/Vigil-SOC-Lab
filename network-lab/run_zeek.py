"""Run Zeek and tshark over the committed lab pcaps and save the results under artifacts/zeek/.

    python network-lab/run_zeek.py

Both tools read the pcap files offline with no network access (--network none). For each pcap
the Zeek conn, dns, ssl and notice logs are written as JSON, and tshark's TCP and UDP
conversation counts go to artifacts/zeek/tshark-conversations.json for tools/zeek_summary.py.
"""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PCAPS = ROOT / "network-lab" / "pcaps"
OUT = ROOT / "artifacts" / "zeek"
ZEEK = "zeek/zeek:9.0.1@sha256:524cb0ce29f26a6a954fb9c357a8f92b95812476d8240f0ece26617ace249dd0"
NETSHOOT = "nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
LOGS = ("conn", "dns", "ssl", "notice")


def run(*args: str) -> str:
    return subprocess.run(["docker", "run", "--rm", "--network", "none", *args],
                          capture_output=True, text=True, check=True).stdout


def tshark_conversations(name: str) -> dict[str, int]:
    counts = {}
    for proto in ("tcp", "udp"):
        text = run("-v", f"{PCAPS}:/p:ro", NETSHOOT, "tshark", "-r", f"/p/{name}.pcap", "-q", "-z", f"conv,{proto}")
        # Conversation rows contain "<->"; the header and footer lines do not.
        counts[proto] = sum("<->" in line for line in text.splitlines())
    return counts


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    conversations = {}
    for pcap in sorted(PCAPS.glob("*.pcap")):
        name = pcap.stem
        dest = OUT / name
        dest.mkdir(exist_ok=True)
        for old in dest.glob("*.log"):
            old.unlink()
        run("-v", f"{PCAPS}:/p:ro", "-v", f"{dest}:/out", "-w", "/out", ZEEK,
            "zeek", "-C", "-r", f"/p/{name}.pcap", "LogAscii::use_json=T")
        for extra in dest.glob("*.log"):
            if extra.stem not in LOGS:
                extra.unlink()  # keep only the logs the lab uses
        conversations[name] = tshark_conversations(name)
        print(f"{name}: {', '.join(sorted(p.stem for p in dest.glob('*.log')))}; tshark {conversations[name]}")
    (OUT / "tshark-conversations.json").write_text(json.dumps(conversations, indent=2, sort_keys=True) + "\n",
                                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
