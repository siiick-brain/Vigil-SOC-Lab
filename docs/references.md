# References

Every outside source this lab runs, downloads or draws on, with its link and licence. Licences were
read from each project's licence file through the GitHub API on 2026-11-16. No text or code from these
sources is copied into this repository unless a row says so.

## Wazuh

| Source | Link | Licence | Use in the lab |
| --- | --- | --- | --- |
| Wazuh v4.14.9 | [Release](https://github.com/wazuh/wazuh/releases/tag/v4.14.9) | GPL-2.0 with an OpenSSL linking exception (licence file at the v4.14.9 tag) | Manager, agents, built-in decoders and rules |
| Wazuh Docker v4.14.9 | [Repository at the tag](https://github.com/wazuh/wazuh-docker/tree/v4.14.9) | GPL-2.0 | Single-node layout and indexer configuration followed in `lab/compose.yml` |
| Wazuh indexer configuration | [wazuh.indexer.yml](https://github.com/wazuh/wazuh-docker/blob/v4.14.9/single-node/config/wazuh_indexer/wazuh.indexer.yml) | GPL-2.0 | Reference for the indexer settings |
| Wazuh package repositories | [apt](https://packages.wazuh.com/4.x/apt/) and [yum](https://packages.wazuh.com/4.x/yum/) | GPL-2.0 packages | Agent install in the web01 and db01 images |
| Wazuh password management | [Documentation](https://documentation.wazuh.com/current/user-manual/user-administration/password-management.html) | Documentation, read only | Changing the default passwords |

Newer Wazuh releases license the engine under AGPL-3.0; this lab pins 4.14.9.

## Container images

All images are pinned by digest in `lab/compose.yml`, the Dockerfiles or the scripts that run them.

| Image | Project | Licence | Use in the lab |
| --- | --- | --- | --- |
| `wazuh/wazuh-manager`, `wazuh/wazuh-indexer`, `wazuh/wazuh-dashboard` 4.14.9 | [wazuh-docker](https://github.com/wazuh/wazuh-docker) | GPL-2.0 | SIEM stack |
| `axllent/mailpit:v1.31.6` | [Mailpit](https://github.com/axllent/mailpit) | MIT | Local inbox for the phishing exercise |
| `bkimminich/juice-shop:v20.3.0` | [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) | MIT | Deliberately vulnerable web app |
| `nginx:1.31.7-alpine` | [nginx](https://github.com/nginx/nginx) | BSD-2-Clause | Reverse proxy and access log |
| `cowrie/cowrie:3.1.12` | [Cowrie](https://github.com/cowrie/cowrie) | BSD-3-Clause (LICENSE.rst in the image, release 3.1.12, revision 484021d) | SSH honeypot on the internal lab network (`docs/honeypot.md`) |
| `zaproxy/zap-stable:20261026` | [ZAP](https://github.com/zaproxy/zaproxy) | Apache-2.0 | Baseline and active scans of the lab nginx |
| `zeek/zeek:9.0.1` | [Zeek](https://github.com/zeek/zeek) | BSD-3-Clause style (University of California) | Network logs from the lab pcaps |
| `falcosecurity/falco:0.45.2` | [Falco](https://github.com/falcosecurity/falco), [drivers](https://github.com/falcosecurity/libs/tree/master/driver) | Apache-2.0; the kernel and eBPF drivers are dual GPL-2.0 or MIT | Runtime detection in lab containers |
| `coredns/coredns:1.15.0` | [CoreDNS](https://github.com/coredns/coredns) | Apache-2.0 | DNS server for the network lab |
| `nicolaka/netshoot:v0.16` | [netshoot](https://github.com/nicolaka/netshoot) | Apache-2.0 | tcpdump, tshark, curl and nc clients |
| `instrumentisto/nmap:7.98-r2` | [Image](https://github.com/instrumentisto/nmap-docker-image), [Nmap](https://github.com/nmap/nmap) | Image: Blue Oak 1.0.0; Nmap: Nmap Public Source License 0.95 | Port scan simulation against lab hosts |
| `ubuntu:24.04` | [Ubuntu](https://hub.docker.com/_/ubuntu) | Distribution packages under their own licences | Base of web01, the firewall and the app |
| `rockylinux/rockylinux:9.6` | [Rocky Linux](https://hub.docker.com/r/rockylinux/rockylinux) | Distribution packages under their own licences | Base of db01 |
| `python:3.12.15-slim-bookworm` | [Docker official image](https://github.com/docker-library/python) | Image files MIT; Python PSF licence; Debian packages under their own licences | Simulator container |
| `alpine:3.24.3` with `wireguard-tools` | [Alpine](https://hub.docker.com/_/alpine), [wireguard-tools](https://github.com/WireGuard/wireguard-tools) | Alpine packages under their own licences; wireguard-tools GPL-2.0 | WireGuard lab peers |
| `alpine:3.22.1` | [Alpine](https://hub.docker.com/_/alpine) | Alpine packages under their own licences | Runs openssl in `scripts/generate-certs.ps1` to make the lab certificates |
| `debian:bookworm-20261027-slim` | [Debian](https://hub.docker.com/_/debian) | Debian packages under their own licences | Runs `ufw --dry-run` in `network-lab/firewall/validate-ufw.sh` |

## Data and frameworks

| Source | Link | Licence | Use in the lab |
| --- | --- | --- | --- |
| MITRE ATT&CK | [mitre/cti](https://github.com/mitre/cti) | ATT&CK terms of use: royalty-free licence that requires MITRE's copyright notice on copies | Technique IDs in rules and `docs/attack-coverage.md`; no ATT&CK text is copied |
| ATT&CK Navigator | [attack-navigator](https://github.com/mitre-attack/attack-navigator) | Apache-2.0 | Layer format of `artifacts/vigil-attack-layer.json` |
| SecLists | [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) | MIT | Password list fetched at a pinned commit by `scripts/fetch_wordlist.py`; not committed |

## Reference repositories

| Source | Link | Licence | Use in the lab |
| --- | --- | --- | --- |
| Clouds-Against-Humanity | [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity) | Apache-2.0 | Zero trust principles mapped in `docs/zero-trust.md`, written in our own words |
| DFIR-LABS | [Azr43lKn1ght/DFIR-LABS](https://github.com/Azr43lKn1ght/DFIR-LABS) | MIT | Section order of the IR report and timeline templates in `ir/templates/`; the text is original |
| LabEx Kali tutorials | [labex-labs/kali-free-tutorials](https://github.com/labex-labs/kali-free-tutorials) | No licence published | Exercise ideas only; nothing copied |
| LabEx Linux tutorials | [labex-labs/linux-free-tutorials](https://github.com/labex-labs/linux-free-tutorials) | No licence published | Exercise ideas only; nothing copied |

A repository with no licence grants no right to reuse its content, so the two LabEx repositories are
listed only as places the exercise ideas came from.

## Development tools and Python packages

| Source | Link | Licence | Use in the lab |
| --- | --- | --- | --- |
| paramiko 5.0.1 | [paramiko/paramiko](https://github.com/paramiko/paramiko) | LGPL-2.1 | SSH client in the simulator image (`lab/simulator/Dockerfile`) |
| pytest | [pytest-dev/pytest](https://github.com/pytest-dev/pytest) | MIT | Test runner |
| Hypothesis | [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis) | MPL-2.0 | Property tests for the auth log analyzer |
| PyYAML | [yaml/pyyaml](https://github.com/yaml/pyyaml) | MIT | Reading compose files and hunts in tests |
| Ruff | [astral-sh/ruff](https://github.com/astral-sh/ruff) | MIT | Linting |
| gitleaks | [gitleaks/gitleaks](https://github.com/gitleaks/gitleaks) | MIT | Secret scan of staged changes in the pre-commit hook and of the full history in CI |
