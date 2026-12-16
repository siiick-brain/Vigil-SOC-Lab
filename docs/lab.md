# Lab setup

The Wazuh manager, indexer and dashboard use the verified stable release `4.14.9`. Ubuntu `web01` and Rocky Linux `db01` install the Wazuh agent package at `4.14.9`. Container images are pinned by both version tag and registry digest.

Endpoints, the application and simulations use the internal `vigil-lab` network at `172.30.0.0/24`. It must not overlap a Docker network already on the host. The manager, indexer and dashboard also join `vigil-host-access` at `172.31.0.0/24`. This bridge disables IP masquerading and exists to support published host ports. Only central services use it. Published ports bind to `127.0.0.1`. Do not attach endpoints or simulations to the host-access bridge or change `vigil-lab` to an external or host network.

## Requirements

Use Docker Desktop with the WSL 2 backend and at least 8 GB of memory assigned to Docker. The current service limits reserve up to 7 GB before container overhead. Provide additional host memory for Windows and WSL. Docker reported 15.5 GiB available to the engine in the recorded setup check. Actual memory use has not been measured.

## Start

1. Run `scripts/init-env.ps1` in PowerShell. It creates `.env` with eight distinct random passwords and a random honeypot username. It does not print them.
2. Run `scripts/set-wsl-sysctl.ps1` in PowerShell. The `vm.max_map_count` value resets after WSL or Windows restarts.
3. Run `scripts/generate-certs.ps1`. It stores service-scoped certificates in named Docker volumes outside the repository. The temporary CA private key is not persisted.
4. Run `docker compose --env-file .env --file lab/compose.yml up --build --detach`.

The dashboard is intended to be available at `https://localhost:8443`. Its certificate is issued by the lab CA. Do not ignore certificate errors outside this local lab.

## Resource and verification status

| Check | Status | Evidence |
|---|---|---|
| Current Wazuh stable version | Verified | Official Wazuh release feed reported `v4.14.9` on 2026-10-30. |
| Compose service and safety configuration | Verified | `tests/test_lab_stack.py` checks image digests, network membership, the no-masquerade bridge, resource limits, healthchecks and loopback port bindings. |
| Manager API, indexer and dashboard | Verified | Authenticated requests to the local API, indexer and dashboard returned HTTP 200 after startup. |
| Endpoint enrollment | Verified | `agent_control -lc` showed `web01` and `db01` as active. |
| Published host ports | Verified | `docker compose ps` showed manager, indexer and dashboard ports bound to `127.0.0.1`. |
| Host memory requirement | Not verified | The engine reports 15.5 GiB available, but runtime memory use has not been measured. |
