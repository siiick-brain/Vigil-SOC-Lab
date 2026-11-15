"""The simulator image runs the simulations from inside the lab network."""
import re
from pathlib import Path

DOCKERFILE = Path(__file__).resolve().parents[1] / "lab" / "simulator" / "Dockerfile"


def test_simulator_image_is_pinned_and_runs_as_non_root() -> None:
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert re.search(r"^FROM python:[\d.]+-slim-bookworm@sha256:[0-9a-f]{64}$", text, re.MULTILINE)
    assert re.search(r"paramiko==\d+\.\d+\.\d+", text)
    assert re.search(r"^USER sim$", text, re.MULTILINE)
