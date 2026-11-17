import os
import subprocess
from pathlib import Path

INDEXER_CONFIG = "/usr/share/wazuh-indexer/config"
SECURITY_ADMIN = (
    "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh"
)
PASSWORD_TOOL = (
    "/usr/share/wazuh-indexer/plugins/opensearch-security/tools/"
    "wazuh-passwords-tool.sh"
)


def read_credentials(env_path: Path) -> dict[str, str]:
    if not env_path.is_file():
        raise ValueError("Required credentials are missing from .env")

    values: dict[str, str] = {}
    for line in env_path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.partition("=")
        if separator:
            values[name.strip()] = value.strip()

    required = ("INDEXER_PASSWORD", "DASHBOARD_SERVICE_PASSWORD")
    if any(not values.get(name) for name in required):
        raise ValueError("INDEXER_PASSWORD and DASHBOARD_SERVICE_PASSWORD are required in .env")
    return {name: values[name] for name in required}


def _run(
    command: list[str], root: Path, environment: dict[str, str] | None = None
) -> str:
    result = subprocess.run(
        command,
        cwd=root,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        details = "\n".join(
            part.strip() for part in (result.stderr, result.stdout) if part.strip()
        )
        if environment is not None:
            for name, value in environment.items():
                if value and any(
                    marker in name.upper() for marker in ("PASSWORD", "SECRET", "TOKEN")
                ):
                    details = details.replace(value, "[REDACTED]")
        lines = [
            "[REDACTED sensitive output]"
            if any(
                marker in line.lower() for marker in ("password", "secret", "token")
            )
            else line
            for line in details.splitlines()
        ]
        details = "\n".join(lines[-20:])
        suffix = f" {details}" if details else ""
        raise RuntimeError(
            f"Indexer bootstrap command failed with exit code {result.returncode}.{suffix}"
        )
    return result.stdout.strip()


def bootstrap_indexer(root: Path) -> None:
    credentials = read_credentials(root / ".env")
    compose = [
        "docker",
        "compose",
        "--env-file",
        ".env",
        "--file",
        str(root / "lab" / "compose.yml"),
    ]
    container_id = _run([*compose, "ps", "-q", "indexer"], root)
    if not container_id:
        raise RuntimeError("The Wazuh indexer container is not running")

    docker = ["docker", "exec", container_id]
    status = _run(
        [
            *docker,
            "curl",
            "--silent",
            "--insecure",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://localhost:9200",
        ],
        root,
    )
    if status == "503":
        _run(
            [
                "docker",
                "exec",
                "--user",
                "1000:1000",
                "--env",
                "OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk",
                container_id,
                SECURITY_ADMIN,
                "-h",
                "localhost",
                "-p",
                "9200",
                "-cd",
                f"{INDEXER_CONFIG}/opensearch-security",
                "-icl",
                "-nhnv",
                "-cacert",
                f"{INDEXER_CONFIG}/certs/root-ca.pem",
                "-cert",
                f"{INDEXER_CONFIG}/certs/admin.pem",
                "-key",
                f"{INDEXER_CONFIG}/certs/admin-key.pem",
            ],
            root,
        )
    elif status not in {"200", "401"}:
        raise RuntimeError(f"Indexer returned unexpected HTTP status {status}")

    environment = os.environ.copy()
    environment.update(credentials)
    password_command = f"""set -eu
password_file="$(mktemp /dev/shm/vigil-indexer-passwords.XXXXXX)"
shim_dir="$(mktemp -d /tmp/vigil-indexer-rpm.XXXXXX)"
config_dir="$(mktemp -d /tmp/vigil-indexer-config.XXXXXX)"
config_link_created=0
cleanup() {{
    rm -f "$password_file" "$shim_dir/rpm"
    rmdir "$shim_dir"
    if [ "$config_link_created" -eq 1 ]; then
        rm -f /etc/wazuh-indexer
    fi
    rm -rf "$config_dir"
}}
trap cleanup EXIT
chmod 600 "$password_file"
printf '%s\\n' \\
    '#!/bin/sh' \\
    'if [ "$1" = "-q" ] && [ "$2" = "wazuh-indexer" ]; then exit 0; fi' \\
    'exec /usr/bin/rpm "$@"' > "$shim_dir/rpm"
chmod 700 "$shim_dir/rpm"
PATH="$shim_dir:$PATH"
export PATH
hash -r
if [ -e /etc/wazuh-indexer ] || [ -L /etc/wazuh-indexer ]; then
    printf '%s\\n' 'Unexpected existing /etc/wazuh-indexer path.' >&2
    exit 1
fi
if ! grep -Eq '^network\\.host: 0\\.0\\.0\\.0[[:space:]]*$' "{INDEXER_CONFIG}/opensearch.yml"; then
    printf '%s\\n' 'The indexer network.host value is not the expected container bind address.' >&2
    exit 1
fi
ln -s "{INDEXER_CONFIG}/certs" "$config_dir/certs"
ln -s "{INDEXER_CONFIG}/opensearch-security" "$config_dir/opensearch-security"
sed 's/^network.host: 0\\.0\\.0\\.0[[:space:]]*$/network.host: localhost/' \\
    "{INDEXER_CONFIG}/opensearch.yml" | tr -d '\\r' > "$config_dir/opensearch.yml"
ln -s "$config_dir" /etc/wazuh-indexer
config_link_created=1
printf 'indexer_username: admin\\nindexer_password: %s\\nindexer_username: kibanaserver\\nindexer_password: %s\\n' "$INDEXER_PASSWORD" "$DASHBOARD_SERVICE_PASSWORD" > "$password_file"
{PASSWORD_TOOL} -f "$password_file" -c {INDEXER_CONFIG}/certs/admin.pem -k {INDEXER_CONFIG}/certs/admin-key.pem -v
"""  # noqa: E501 (shell script kept verbatim)
    _run(
        [
            "docker",
            "exec",
            "--user",
            "0",
            "--env",
            "INDEXER_PASSWORD",
            "--env",
            "DASHBOARD_SERVICE_PASSWORD",
            container_id,
            "bash",
            "-c",
            password_command,
        ],
        root,
        environment,
    )

    for username, password_variable in (
        ("admin", "INDEXER_PASSWORD"),
        ("kibanaserver", "DASHBOARD_SERVICE_PASSWORD"),
    ):
        auth_check = (
            'status="$(curl --silent --insecure --output /dev/null '
            '--write-out "%{http_code}" '
            f'--user "{username}:${password_variable}" '
            "https://localhost:9200)\"\nprintf '%s' \"$status\""
        )
        status = _run(
            [
                "docker",
                "exec",
                "--env",
                password_variable,
                container_id,
                "bash",
                "-c",
                auth_check,
            ],
            root,
            environment,
        )
        if status != "200":
            raise RuntimeError(
                f"Indexer {username} authentication failed with HTTP {status}"
            )


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    bootstrap_indexer(root)
    print("Indexer security initialized and default service passwords changed.")


if __name__ == "__main__":
    main()
