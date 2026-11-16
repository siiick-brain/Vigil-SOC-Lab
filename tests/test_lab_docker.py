import subprocess
from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from tools import lab_docker


def test_netshoot_digest_is_defined_only_in_the_shared_module() -> None:
    tracked = subprocess.run(["git", "ls-files", "*.py"], cwd=lab_docker.ROOT, capture_output=True,
                             text=True, check=True).stdout.split()
    digest = lab_docker.NETSHOOT.split("@sha256:")[1]
    owners = [name for name in tracked if digest in (lab_docker.ROOT / name).read_text(encoding="utf-8")]
    assert owners == ["tools/lab_docker.py"]


def test_compose_container_refuses_a_stopped_service() -> None:
    with (patch("tools.lab_docker.subprocess.run", return_value=CompletedProcess([], 0, stdout="\n", stderr="")),
          pytest.raises(RuntimeError, match="nginx container is not running")):
        lab_docker.compose_container("nginx")


def test_compose_container_returns_the_id() -> None:
    with patch("tools.lab_docker.subprocess.run", return_value=CompletedProcess([], 0, stdout="abc123\n", stderr="")) as run:
        assert lab_docker.compose_container("manager") == "abc123"
    assert run.call_args.args[0][-3:] == ["ps", "-q", "manager"]


@pytest.mark.parametrize("bad", ["http://example.com", "https://vigil-nginx", "http://vigil-nginx:8080",
                                 "http://vigil-nginx.evil.test", "http://u@vigil-nginx", "http://vigil-nginx/x"])
def test_check_target_refuses_everything_but_the_lab_nginx(bad: str) -> None:
    assert lab_docker.check_target(lab_docker.LAB_NGINX) == "http://vigil-nginx"
    with pytest.raises(ValueError, match="outside the lab"):
        lab_docker.check_target(bad)
