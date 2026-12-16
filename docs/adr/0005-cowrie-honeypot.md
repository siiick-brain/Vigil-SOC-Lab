# ADR 0005: Add a Cowrie SSH honeypot inside the lab network

## Status

Accepted

## Context

The lab detects SSH abuse only on web01 and db01, where every login is also a real login. A honeypot
shows what an intruder does after a login without giving them a real shell. Its log also has fields the
endpoints cannot give: the session id, each command line and each file transfer. The honeypot must keep
the lab isolation in [ADR 0004](0004-lab-isolation.md): no published ports, no route out and no change to
the other services.

Three facts about the pinned image `cowrie/cowrie:3.1.12` shaped the decision. Its JSON lines start
with `session`, not `eventid`. Its `wget` and `curl` refuse every private address, the lab subnet
included, with no setting to change that. It has no limit on concurrent sessions.

## Decision

Run Cowrie 3.1.12, pinned by digest, on `vigil-lab` at `172.30.0.90` only. It publishes no port and does
not join `vigil-host-access`. It drops every capability, sets `no-new-privileges`, runs with a read-only
root filesystem, keeps its state in size-limited tmpfs mounts and has CPU, memory and process limits.

Start it through `lab/cowrie/launch.py`, mounted read only and run by the image's own Python because
the image has no shell. The launcher:

- writes the user database from `COWRIE_LAB_USERNAME` and `COWRIE_LAB_PASSWORD` in `.env`, so one fixed
  fake account succeeds and every other attempt fails;
- removes exactly one address, the lab nginx `172.30.0.71`, from Cowrie's download blocklist and refuses
  any address outside the lab subnet;
- rotates `cowrie.json` when it passes a size limit or on `SIGUSR1` and keeps a fixed number of old files.

Cowrie writes JSON to the `cowrie-logs` volume, which the manager mounts read only and reads as a JSON
`localfile`. The decoder `vigil-cowrie` is a child of the built-in json decoder. Rules `100123` to
`100130` follow [ADR 0002](0002-rule-ids-and-tuning.md). Two rules correlate: `100125` on `src_ip` and
`100130` on the Cowrie `session` field. `100129` stays a standalone alert for any confirmed download,
so a download with no matching command still raises level 12.

Amendment (2026-12-16): the first draft had `100129` itself correlate on `session`. Against Wazuh
4.14.9 an `if_matched_sid` rule with no `if_sid` becomes a child of the rule it names and never sees
the download event, so it could not fire. `100130` is a child of `100129` that also needs `100128` in
the same `session` within 120 seconds.

Alternatives considered:

- Serving the download from a public address: the lab has no route out and must not get one.
- Patching the image or building a derived image: a mounted launcher keeps the pinned digest as is and
  keeps the change in one reviewed file.
- Cowrie's own daily rotation: it never deletes old files, so retention would be unbounded.

## Consequences

The honeypot adds one container and one volume; nothing else in the lab changes. The probe can
show a confirmed transfer only from the lab nginx; every other private address stays blocked by Cowrie.
Login events hold the attempted password, so the lab password reaches the indexer. Committed samples
and evidence replace it with `[REDACTED]` and a test scans tracked files for every `.env` password.
Cowrie cannot cap concurrent sessions, so the container limits are the only bound. Size rotation copies
and then truncates the file, so a line written between those two steps can be lost. Removal steps are
in [docs/honeypot.md](../honeypot.md).
