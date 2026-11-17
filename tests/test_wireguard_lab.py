"""WireGuard lab: keys stay out of git, templates hold placeholders, the run stays in the lab."""
import importlib.util
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WG = ROOT / "network-lab" / "wireguard"
sys.path.insert(0, str(ROOT))
spec = importlib.util.spec_from_file_location("run_tunnel", WG / "run_tunnel.py")
tunnel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tunnel)  # type: ignore[union-attr]
KEY = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=")  # a base64 Curve25519 key


def test_key_directory_is_ignored_by_git() -> None:
    result = subprocess.run(["git", "check-ignore", "network-lab/wireguard/keys/gateway.key"], cwd=ROOT,
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0


def test_templates_hold_placeholders_not_keys() -> None:
    for conf in ("gateway.conf", "analyst.conf"):
        text = (WG / conf).read_text(encoding="utf-8")
        assert "PLACEHOLDER" in text and not KEY.search(text)


def test_split_tunnel_routes_only_the_tunnel_and_protected_networks() -> None:
    analyst = (WG / "analyst.conf").read_text(encoding="utf-8")
    allowed = re.search(r"^AllowedIPs = (.+)$", analyst, re.MULTILINE).group(1)
    assert allowed == f"{tunnel.GATEWAY_TUNNEL_IP}/32, {tunnel.PROTECTED_NET}"
    assert "0.0.0.0/0" not in analyst


def test_tunnel_script_never_routes_everything() -> None:
    assert "0.0.0.0/0" not in (WG / "run_tunnel.py").read_text(encoding="utf-8")


def test_image_is_pinned_and_addresses_are_lab_only() -> None:
    dockerfile = (WG / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^FROM alpine:[\d.]+@sha256:[0-9a-f]{64}$", dockerfile, re.MULTILINE)
    for address in (tunnel.GATEWAY_IP, tunnel.ANALYST_IP):
        assert tunnel.validate_lab_target(address) == address


def test_no_command_reveals_a_private_key() -> None:
    source = (WG / "run_tunnel.py").read_text(encoding="utf-8")
    assert "private-key /tmp/wg.key" in source  # the key is passed by file, never on a command line
    for leak in ("show all private-key", "showconf", "cat /tmp/wg.key"):
        assert leak not in source


def test_gen_keys_writes_private_material_only_under_keys() -> None:
    script = (WG / "gen-keys.sh").read_text(encoding="utf-8")
    assert re.search(r"^umask 077$", script, re.MULTILINE)  # files are never briefly world-readable
    # Filled configs go to the ignored keys directory; the tracked templates stay placeholders.
    assert '"$OUTDIR/gateway.conf"' in script and '"$OUTDIR/analyst.conf"' in script
    # Keys must never appear in a process argument list (sed -e "...$(cat key)...").
    assert not re.search(r"-e\s+\"[^\"]*\$\(cat", script)
    # Refuse an output directory that would overwrite the tracked templates.
    assert 'basename "$OUTDIR"' in script and "keys" in script


def test_gen_keys_refuses_the_template_directory(tmp_path) -> None:
    import shutil
    if not shutil.which("sh"):
        import pytest
        pytest.skip("needs a POSIX shell")
    result = subprocess.run(["sh", str(WG / "gen-keys.sh"), str(WG)], capture_output=True, text=True, check=False)
    assert result.returncode != 0 and "keys" in result.stderr
    assert "PLACEHOLDER" in (WG / "gateway.conf").read_text(encoding="utf-8")


def test_recorded_run_shows_handshake_ping_split_routes_and_rotation() -> None:
    run = (ROOT / "artifacts" / "network" / "wireguard-run.txt").read_text(encoding="utf-8")
    assert re.search(r"^== recorded \d{4}-\d{2}-\d{2}T", run, re.MULTILINE)
    assert "latest handshake" in run and " 0% packet loss" in run
    assert "allowed ips: 10.100.0.1/32, 10.200.0.0/24" in run
    assert "10.200.0.1 dev wg0" in run and "172.30.0.20 dev eth0" in run
    assert "mtu 1420" in run and "== rotated" in run
    # wg prints "private key: (hidden)"; any other value would be a leak.
    assert all(line.strip() == "private key: (hidden)" for line in run.splitlines() if "private key" in line.lower())
    # No full-length key at all: public keys are shortened so secret scanners stay quiet.
    assert not KEY.search(run)
    assert re.search(r"public key: [A-Za-z0-9+/]{8}\.\.\.", run)


def test_shorten_keys_keeps_a_prefix_only() -> None:
    key = "ABCDEFGH" + "A" * 34 + "E="  # synthetic, key-shaped
    assert tunnel.shorten_keys(f"peer: {key}") == "peer: ABCDEFGH..."
