# Zeek over the lab captures

`python network-lab/run_zeek.py` runs Zeek 9.0.1 (pinned image, no network) over every pcap in
`network-lab/pcaps/` with JSON logging. It also runs tshark over the same files. Results are in
`artifacts/zeek/<pcap>/` (`conn.log`, plus `dns.log` and `ssl.log` where the traffic has them)
and `artifacts/zeek/tshark-conversations.json`.

The inputs are the six teaching captures and `detections.pcap`, captured with
`python network-lab/capture_pcaps.py detections`: twelve DNS queries for names that do not exist,
then one TLS 1.3 connection that asks for `updates.unexpected.example`.

Zeek wrote no `notice.log`: none of these captures triggered a notice in Zeek's default scripts.
The runner passes `-C`, which turns off checksum validation, because captures taken on a veth
interface carry offloaded checksums that Zeek would otherwise reject.

## Connection counts: Zeek against tshark

`python tools/zeek_summary.py` compares the TCP and UDP records in each `conn.log` with tshark's
`-z conv,tcp` and `-z conv,udp` conversation counts. `tests/test_zeek_summary.py` asserts that they match.

| pcap | Zeek TCP | Zeek UDP | tshark TCP | tshark UDP |
|---|---|---|---|---|
| detections | 1 | 12 | 1 | 12 |
| dns | 0 | 2 | 0 | 2 |
| port-scan | 15 | 0 | 15 | 0 |
| ssh-failures | 3 | 0 | 3 | 0 |
| tcp-handshake | 1 | 0 | 1 | 0 |
| tcp-retransmission | 1 | 0 | 1 | 0 |
| tls13-handshake | 1 | 0 | 1 | 0 |

The port scan counts 15 because each retried SYN uses a new source port, so both tools see a new connection.

## Wazuh decoder and rules

Wazuh's built-in `json` decoder parses every JSON line first. `wazuh/decoders/vigil_zeek_json.xml`
is a child of it that names Zeek records `vigil-zeek` (a line starting with `{"ts":<number>,"uid":"C`).

| Rule | Level | Condition | ATT&CK and reason |
|---|---|---|---|
| 100114 | 3 | One Zeek DNS record with `rcode_name` NXDOMAIN | T1568.002 as a contributing signal only; one missing name is normal, the burst in 100115 is the finding |
| 100115 | 10 | 10 NXDOMAIN records for the same `id.orig_h` within 60 seconds | T1568.002 Domain Generation Algorithms: malware that generates domain names tries many that do not exist |
| 100116 | 8 | A Zeek SSL record whose `server_name` is not `server`, `web01` or `db01` under `vigil.test` | T1573.002 Encrypted Channel: an endpoint opening TLS to an unknown name is a common shape of encrypted command and control |

The samples in `tests/rule_samples.json` are the Zeek records themselves. 100115 fires on the
tenth NXDOMAIN record and then resets, so its positive sample is the first ten records of
`artifacts/zeek/detections/dns.log`. The benign samples are the two records of the teaching DNS
capture (one NXDOMAIN, which stays at 100114) and the TLS record for `server.vigil.test` (no alert).
A synthetic record with `server_name` removed (a client that sends no SNI) also raises no alert.

Zeek logs are replayed through the Wazuh logtest API. They are not shipped to the manager live.
