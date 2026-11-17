# Zero trust in the lab

This page maps the zero trust ideas taught in
[Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity) (Apache-2.0) to the
controls in this lab. The principles are restated in our own words from its README and two of its
wiki pages: "Why ZTNA, not a VPN" and "Plan for failure: blast radius and assuming breach". Nothing
is copied.

The lab is one Docker host on one PC. It has no identity provider and no per-request access proxy,
so several principles are only partly met. The Status column says which. Hiding version banners
(for example `server_tokens off` in `web-lab/nginx.conf`) is not counted as a control.

## Mapping

| Principle (our words) | Lab control | Evidence | Status |
| --- | --- | --- | --- |
| Nothing listens where an attacker can reach it | Every published port binds to 127.0.0.1: manager 1514, 1515, 514 and 55000, indexer 9200, dashboard 8443, Mailpit 8025, nginx 8080. `vigil-lab` and `vigil-web` are `internal: true`, so the endpoints and Juice Shop have no route out. The manager, indexer, dashboard, Mailpit and nginx also join `vigil-host-access`, which is not internal and has IP masquerading turned off | `lab/compose.yml`; `tests/test_lab_stack.py::test_published_ports_bind_only_to_loopback`; `tests/test_lab_stack.py::test_host_access_network_is_no_nat_and_only_used_by_central_services` | Partial: `vigil-host-access` is not internal |
| Deny by default, then allow what is needed | The lab firewall container drops all incoming and forwarded traffic by default and rate limits SSH per source. The ufw policy for a host states the same rules and is checked with a dry run only | `lab/firewall/entrypoint.sh`; `network-lab/firewall/ufw-policy.txt`; `artifacts/network/ufw-dry-run.txt` | Partial: web01, db01 and the other containers run no host firewall |
| Grant access to one resource, not to a network | The manager accepts syslog only from the firewall address and agents only with the enrollment password. Juice Shop is reachable only through nginx | `tools/configure_ingestion.py`; `tests/test_lab_stack.py::test_agent_enrollment_password_is_configured_on_manager_and_endpoints`; `artifacts/web/isolation-check.txt` | Partial: access is checked per service, not per user and request |
| Check identity on every connection | Dashboard, indexer and manager API each require a password changed from the default | `.env.example`; `docs/references.md` (Wazuh password management) | Partial: passwords only, no MFA and no identity provider |
| Assume a breach and limit how far it spreads | The deliberately vulnerable web app sits on its own internal network with nginx and cannot reach the manager, indexer or endpoints. It drops all Linux capabilities | `lab/compose.yml` (`vigil-web`); `web-lab/check_isolation.py`; `artifacts/web/isolation-check.txt` | In place for the web app; the endpoints share one flat lab network |
| Give each account only what its job needs | The lab user may run four exact command lines as root and nothing else. Falco runs privileged but with no network | `lab/endpoints/sudoers-labuser`; `falco/run_falco.py` | In place |
| Keep credentials out of the code | Secrets live in a gitignored `.env`; `.env.example` holds placeholders. The project's pre-commit hook runs gitleaks on the staged changes and refuses the commit on a finding; CI scans the full history. The simulator container mounts only its own code, so it cannot read `.env` | `scripts/hooks/pre-commit`; `.github/workflows/ci.yml`; `tools/lab_docker.py` | In place |
| Encrypt traffic wherever it travels | The indexer and dashboard serve TLS. The WireGuard lab tunnels traffic between two peers and rotates keys | `network-lab/wireguard/`; `docs/network/wireguard.md` | Partial: lab tools skip certificate checks on localhost (`tools/indexer_client.py`) |
| Pin what you run | Every image is pinned by digest; the wordlist is fetched at a pinned commit and its hash checked | `lab/compose.yml`; `tests/test_lab_stack.py::test_lab_services_are_pinned_isolated_and_resource_limited`; `scripts/fetch_wordlist.py` | In place |
| Watch for misuse and make sure someone reads it | Custom rules raise alerts on brute force, privilege use, persistence, scans and web attacks; the router sends alerts to Slack and to Jira, where tickets are deduplicated and capped per hour | `wazuh/rules/vigil_rules.xml`; `docs/attack-coverage.md`; `wazuh/integrations/router.py` | Partial: routing runs from scripts, not from the manager; live delivery verified once (`docs/live-verification.md`) |
| Recovery that was never tested does not count | No backup or restore of the indexer or manager has been run | None | Gap |
| Shared credentials widen the reach of one compromise | Each Wazuh component has its own password in `.env` | `.env.example` | Partial: the lab tools use the indexer admin account |

## Gaps worth closing next

- Test a restore of the indexer and manager from backup and record it.
- Give the lab tools a read-only indexer user instead of the admin account.
- Pin the lab certificate authority in `tools/indexer_client.py` instead of skipping verification.
- Split web01 and db01 onto separate networks so a foothold on one cannot reach the other.
- Run a host firewall on the endpoints, not only on the firewall container.
