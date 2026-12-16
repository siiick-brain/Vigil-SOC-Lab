"""Constants and Docker helpers shared by the lab scripts (network lab, Falco, web lab)."""
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
NETSHOOT = "nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
LAB_NETWORK = "vigil-soc-lab"
LAB_NGINX = "http://vigil-nginx"


def docker(*args: str, stdin: str | None = None) -> str:
    """Run a docker command and return its stdout; raise if it fails."""
    return subprocess.run(["docker", *args], input=stdin, capture_output=True, text=True, check=True).stdout


def compose_container(service: str) -> str:
    """Return the container id of a running lab compose service."""
    cid = docker("compose", "--env-file", str(ROOT / ".env"), "-f", str(ROOT / "lab" / "compose.yml"),
                 "ps", "-q", service).strip()
    if not cid:
        raise RuntimeError(f"the lab {service} container is not running")
    return cid


# The only .env values the simulations read: the web01 password and the fake honeypot account.
SIMULATOR_SECRETS = ("WEB01_SSH_PASSWORD", "COWRIE_LAB_USERNAME", "COWRIE_LAB_PASSWORD")
# Only what the simulations import: the simulate package (with its wordlist cache) and one script.
SIMULATOR_MOUNTS = (("simulate", "/repo/simulate"), ("scripts/fetch_wordlist.py", "/repo/scripts/fetch_wordlist.py"))


def read_env(key: str) -> str:
    env = ROOT / ".env"
    for line in env.read_text(encoding="utf-8").splitlines() if env.is_file() else []:
        name, sep, value = line.partition("=")
        if sep and name.strip() == key:
            return value.strip().strip("\"'")
    return ""


def simulator_args() -> tuple[list[str], dict[str, str]]:
    """docker run arguments that give the simulator only its own code, and the environment to run them in.

    The repository is not mounted: .env, private/ (saved logins) and .git stay outside the container.
    The values the simulations need are passed by name with -e, so they are never on a command line.
    """
    env = dict(os.environ)
    args: list[str] = []
    for source, target in SIMULATOR_MOUNTS:
        args += ["-v", f"{ROOT / source}:{target}:ro"]
    for key in SIMULATOR_SECRETS:
        env[key] = env.get(key) or read_env(key)
        args += ["-e", key]
    return args, env


def check_target(url: str) -> str:
    """Refuse every web target except the lab nginx: no other host, scheme, port, path or credentials."""
    parts = urlsplit(url)
    if (parts.scheme, parts.netloc, parts.path, parts.query) != ("http", "vigil-nginx", "", ""):
        raise ValueError(f"refusing {url}: target is outside the lab (only {LAB_NGINX} is allowed)")
    return url
