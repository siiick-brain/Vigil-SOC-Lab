# Containment checklist

Use this checklist during the containment phase of an incident.

- [ ] Isolate network access:
  - [ ] Block attacker source address at firewall.
  - [ ] Apply restrictive iptables rules on the affected container.
- [ ] Session termination:
  - [ ] List active SSH sessions (`who` or `w`).
  - [ ] Terminate rogue terminal sessions (`pkill -KILL -t <pts>`).
- [ ] Credential mitigation:
  - [ ] Lock compromised user account (`passwd -l <user>`).
  - [ ] Expire existing Kerberos or SSH session tokens.
- [ ] Process containment:
  - [ ] Identify rogue process ID (`ps aux | grep <pattern>`).
  - [ ] Suspend or terminate the rogue process tree (`kill -STOP <pid>` or `kill -9 <pid>`).
- [ ] Central telemetry verification:
  - [ ] Confirm Wazuh agent continues forwarding security events.
  - [ ] Verify Wazuh manager receives endpoint heartbeats.
- [ ] Handoff to eradication:
  - [ ] Record containment timestamp in incident tracking log.
  - [ ] Notify Incident Commander of successful containment.
