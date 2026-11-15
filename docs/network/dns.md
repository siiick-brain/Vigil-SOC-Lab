# DNS in the lab capture

`network-lab/pcaps/dns.pcap` holds two queries from the client (172.30.0.51) to a CoreDNS
server at 172.30.0.53. The server is authoritative for `vigil.test` only and has no
forwarder, so no query can leave the lab. See [TCP/IP](tcp-ip.md) for how to run tshark. The
field values below are saved in `artifacts/network/tshark-fields.txt`.

```text
tshark -r /p/dns.pcap
tshark -r /p/dns.pcap -T fields -e frame.number -e dns.id -e dns.flags.rcode -e dns.a -e dns.soa.mname
```

| Question | Answer |
|---|---|
| How is a reply matched to its query? | By the transaction ID: 0x8323 in frames 1 and 2, 0x9c23 in frames 3 and 4. UDP has no connection, so the ID and the port pair do the matching. |
| What does the server return for `web01.vigil.test`? | Frame 2: response code 0 (no error) and an A record of 172.30.0.20, plus the zone's NS record. |
| What does it return for `nonexistent.vigil.test`? | Frame 4: response code 3, NXDOMAIN ("No such name"). |
| Why does the NXDOMAIN answer carry a SOA record? | The authority section holds the zone SOA (`ns.vigil.test`) so resolvers know how long they may cache the negative answer. |
| Which transport and port? | UDP. Queries go to port 53 (frames 1 and 3) and answers come from port 53 (frames 2 and 4), as `artifacts/network/tshark-fields.txt` shows. |
