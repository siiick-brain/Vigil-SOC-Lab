# Falco runtime detection

Runtime detection is verified on Docker Desktop. Falco 0.45.2 (pinned image) opened its modern
BPF probe on the Docker Desktop WSL 2 kernel. It reported that TOCTOU mitigation programs could not
attach for some system calls and that detection continues (`artifacts/falco/falco-startup.log`).
The run below confirms detection.

## Rules

`falco/vigil_falco_rules.yaml` holds three rules and loads on its own. Falco raises only the first
rule that matches an event, so loading Falco's default rules first would let them take these events.
The conditions are written out instead of using the default macros. `falco -V` reports the file as
Ok (`artifacts/falco/validate.txt`).

| Falco rule | Wazuh rule | Level | ATT&CK and reason |
|---|---|---|---|
| Vigil shell spawned in a container | 100117 | 7 | T1059.004 Unix shell |
| Vigil write below etc | 100118 | 9 | T1543, loosely: services, cron and startup configuration live under /etc, but so do many harmless files |
| Vigil read of etc shadow | 100119 | 10 | T1003.008: reading /etc/shadow is how password hashes are taken |

The shadow rule ignores the programs that read /etc/shadow during normal logins and account changes
(`unix_chkpwd`, `sshd`, `cron`, `sudo`, `su`, `login`, `passwd`, `chage`, `chpasswd`, `useradd`,
`usermod`, `userdel`).

## Forwarding to Wazuh

`python falco/run_falco.py` starts Falco in a privileged container with no network and no Docker
socket (the privilege is needed for the BPF probe). It runs `head -c 1 /etc/shadow` and a write below
/etc in web01, then collects the alerts. Falco sees every container on the Docker host, so the script
keeps only events whose container ID belongs to the `vigil-soc-lab` compose project. It saves them to
`artifacts/falco/web01-events.json` and appends them to `/var/ossec/logs/falco/events.json` on the
manager, which `tools/configure_ingestion.py` adds as a JSON `localfile`. The decoder
`wazuh/decoders/vigil_falco_json.xml` is a child of the built-in json decoder and relies on Falco
writing JSON keys in alphabetical order (`hostname` then `output`).

## Recorded run

| Fact | Value | Source |
|---|---|---|
| Falco events in the run | 11, of which 9 from lab containers were kept | `raw_event_count` and `events` in `artifacts/falco/web01-events.json` |
| web01 detections | shadow read by `head`, the shell and the write to `/etc/vigil-falco-test` | same file |
| Wazuh alerts after forwarding | 100117: 7, 100118: 1, 100119: 1 | `artifacts/falco/indexer-counts.json` (query included) |

## Known limits

- Six of the seven shell alerts are container healthchecks (`sh -c` in each lab container). Healthcheck
  shells and `docker exec` shells have the same parent process, so an exception has to name the
  healthcheck commands. Not added yet.
- The shell rule matches the process name, so a renamed shell binary is missed.
- The shadow rule matches the path `/etc/shadow`; reads through a link or a copy are not covered.
  Its exclusions match the command name, so a reader copied to a file named `sudo` or `cron` is skipped.
  Matching executable paths would close that, but the paths differ between the Ubuntu and Rocky endpoints.
- The write rule covers files opened for writing; a file renamed into /etc is not covered.
