"""Run OWASP ZAP against the lab nginx only, from a container on the internal lab network.

    python web-lab/zap_scan.py baseline
    python web-lab/zap_scan.py active

The only accepted target is http://vigil-nginx, which resolves only inside the lab network.
Reports go to artifacts/web/.
"""
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
ZAP = "zaproxy/zap-stable:20261026@sha256:030d3df57735dacbb83464854758e674dd9ad01d79d12a129a8e58b1fd384238"
NETWORK = "vigil-soc-lab"
TARGET = "http://vigil-nginx"
OUT = ROOT / "artifacts" / "web"


def check_target(url: str) -> str:
    """Refuse anything but the lab nginx: no other host, scheme, port, path or credentials."""
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc, parts.path, parts.query) != ("http", "vigil-nginx", "", ""):
        raise ValueError(f"refusing {url}: target is outside the lab (only {TARGET} is allowed)")
    return url


def scan(kind: str, target: str = TARGET) -> int:
    target = check_target(target)
    OUT.mkdir(parents=True, exist_ok=True)
    script = {"baseline": "zap-baseline.py", "active": "zap-full-scan.py"}[kind]
    args = ["docker", "run", "--rm", "--network", NETWORK, "-v", f"{OUT}:/zap/wrk", ZAP, script,
            "-t", target, "-J", f"zap-{kind}.json", "-r", f"zap-{kind}.html", "-I"]
    if kind == "active":
        # Keep the active scan short and scoped to what the spider found on the lab nginx.
        args += ["-m", "2", "-z", "-config scanner.maxScanDurationInMins=10"]
    return subprocess.run(args, check=False).returncode


if __name__ == "__main__":
    raise SystemExit(scan(sys.argv[1] if len(sys.argv) > 1 else "baseline"))
