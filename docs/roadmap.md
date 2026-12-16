# Roadmap

Work that would extend the lab beyond its current scope, in rough order of value. Nothing here is
started.

1. Route alerts from the manager itself if outbound access is ever allowed; today the router runs from
   `scripts/live-demo.ps1` and `scripts/e2e.ps1` (live delivery was verified once on 2026-11-17).
2. Add simulations for the two rules without one: root SSH login (100102, needs a lab-only sshd
   setting) and a user added to the sudo group (100105).
3. Ship Zeek logs live to the manager instead of replaying them, so 100114 to 100116 can raise alerts.
4. Close the zero trust gaps in [zero-trust.md](zero-trust.md): a restore test, a read-only indexer
   user for the tools, a pinned lab certificate authority, separate endpoint networks and host
   firewalls on the endpoints.
5. Run the app container as a non-root user (needs the `app-logs` volume recreated; the Trivy
   exception expires on 2027-03-01).
6. Rerun the ZAP scans against the isolated Juice Shop and add request body logging to see the
   injection probes the access log cannot show.
7. Lock Marp's dependencies for the slide render in CI (only the top package is pinned today).
8. Add more honeypots once the Cowrie pattern has run for a while: OpenCanary (several fake services),
   Conpot (industrial control protocols) and a web honeypot. They are out of scope for the Cowrie
   change ([ADR 0005](adr/0005-cowrie-honeypot.md)) and not started.
9. Cap concurrent honeypot sessions. Cowrie 3.1.12 has no setting for it; today the container's CPU,
   memory and process limits are the only bound ([docs/honeypot.md](honeypot.md)).
