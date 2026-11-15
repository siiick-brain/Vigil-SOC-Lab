# TCP/IP in the lab captures

Every capture in `network-lab/pcaps/` was taken inside the isolated lab network with
`python network-lab/capture_pcaps.py`. Only lab addresses (172.30.0.0/24) appear. The
client is 172.30.0.51, the test server is 172.30.0.50, web01 is 172.30.0.20 and the
lab firewall is 172.30.0.30.

Read a capture with the pinned tshark image:

```powershell
$tshark = "nicolaka/netshoot:v0.16@sha256:b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70"
docker run --rm -v "${PWD}/network-lab/pcaps:/p:ro" $tshark tshark -r /p/tcp-handshake.pcap
```

`python tools/pcap_summary.py network-lab/pcaps/<file>.pcap` gives the same counts without tshark.
The full tshark listing of each capture is saved in `artifacts/network/tshark-<file>.txt`; every
frame number below can be checked there. The traffic setup for each capture is in
`network-lab/capture_pcaps.py`.

## Handshake and teardown (`tcp-handshake.pcap`)

The client sends ten bytes (`hello lab` and a newline) to port 9000 and closes.

```text
tshark -r /p/tcp-handshake.pcap
```

| Question | Answer |
|---|---|
| Which frames are the three-way handshake? | Frame 1 is the SYN, frame 2 the SYN-ACK and frame 3 the final ACK. |
| What relative sequence number does the data start at? | 1, in frame 4, because the SYN in frame 1 consumed sequence number 0. |
| How does the server confirm the data? | Frame 5 acknowledges 11: ten payload bytes after sequence 1. |
| Who closes first? | The client, with FIN in frame 6. The server answers with its own FIN in frame 7 and the client's ACK in frame 8 ends the connection. |
| Which MSS does each side offer? | 1460 in frames 1 and 2, the Ethernet MTU of 1500 minus 40 bytes of IPv4 and TCP headers. |

## Retransmission (`tcp-retransmission.pcap`)

In `capture_pcaps.py` the server drops every second inbound segment on port 9001 with an
iptables `statistic` rule. The client sends 6000 bytes with segmentation offload turned off.

```text
tshark -r /p/tcp-retransmission.pcap -Y "tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.duplicate_ack"
```

| Question | Answer |
|---|---|
| Where does the receiver signal a gap? | Duplicate ACKs for 1449 in frames 8 and 11. The segment that started at 1449 (frame 6) was dropped. |
| How does the sender recover? | Frame 13 is a fast retransmission of sequence 1449, sent after the duplicate ACKs and before any timer expired. |
| Which segment needed a timeout? | Sequence 4345 is resent in frame 15 and again in frame 16, about 220 ms later, after the retransmission timer expired. |
| When is all data acknowledged? | Frame 17 acknowledges 6001, the full 6000 bytes. |
| Are control segments retransmitted too? | Yes. The client FIN is resent in frames 18 and 19 and the server FIN in frame 22. |

`tools/pcap_summary.py` counts 6 retransmitted segments in this file, the same frames tshark marks.

## SSH failure pattern (`ssh-failures.pcap`)

Captured on web01 while `simulate.ssh_brute_force --attempts 3` ran from 172.30.0.51.

```text
tshark -r /p/ssh-failures.pcap -Y "tcp.flags.syn==1 && tcp.flags.ack==0"
tshark -r /p/ssh-failures.pcap -Y "ssh.protocol"
```

| Question | Answer |
|---|---|
| How many connections did the client open? | Three, with SYNs in frames 1, 22 and 46, one per password attempt. |
| What identifies the client software? | The banner `SSH-2.0-paramiko_5.0.1` in frames 4, 25 and 49. The server answers `SSH-2.0-OpenSSH_9.6p1` in frames 6, 27 and 55. |
| Who ends each connection? | The client closes first, with FIN in frames 36, 52 and 72, after the server's last encrypted packet in frames 21, 45 and 71. The server's FINs in frames 37, 53 and 74 answer them. |
| Can the password be read? | No. Everything after the key exchange is encrypted; the failure is visible only as the pattern of short connections and in web01's auth log (rule 100100 in Wazuh). |

## Port scan (`port-scan.pcap`)

Captured on the firewall while the pinned nmap image ran `-sT -Pn -p 21-25,80,443,8080`
against 172.30.0.30.

```text
tshark -r /p/port-scan.pcap -Y "tcp.flags.syn==1" -T fields -e frame.number -e tcp.dstport
```

| Question | Answer |
|---|---|
| How many ports were probed? | Eight: 21, 22, 23, 24, 25, 80, 443 and 8080, in frames 4 to 12. |
| Which port answered? | Port 22, with RST and ACK in frame 11. The firewall policy allows SSH but nothing listens on it, so the kernel refuses the connection: closed, not filtered. |
| What happened to the other ports? | No reply. The default-drop policy discards them, so nmap retries seven ports with new SYNs in frames 15 to 21. nmap treats a port with no answer as filtered. |
| What else is in the capture? | ARP frames (1 to 3, 13, 14, 22, 23) as the containers resolve each other's MAC addresses on the lab bridge. |
