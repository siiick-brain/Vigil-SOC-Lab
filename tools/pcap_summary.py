"""Summarize a small Ethernet pcap: addresses, TCP flags and retransmissions, DNS answers, TLS handshakes.

Standard library only, so the tests run without tshark.
    python tools/pcap_summary.py network-lab/pcaps/dns.pcap
"""
import ipaddress
import json
import struct
import sys
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

MAGICS = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">"}
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10


def _packets(data: bytes, name: str) -> Iterator[bytes]:
    endian = MAGICS.get(data[:4])
    if endian is None or len(data) < 24:
        raise ValueError(f"{name} is not a pcap file")
    if struct.unpack(endian + "I", data[20:24])[0] != 1:
        raise ValueError(f"{name} is not an Ethernet pcap")
    offset = 24
    while offset + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[offset + 8:offset + 12])[0]
        yield data[offset + 16:offset + 16 + incl]
        offset += 16 + incl


def _dns_name(msg: bytes, pos: int) -> str:
    labels = []
    while pos < len(msg) and msg[pos]:
        if msg[pos] & 0xC0:  # compressed pointer: query names in this lab never need one
            break
        labels.append(msg[pos + 1:pos + 1 + msg[pos]].decode("ascii", "replace"))
        pos += 1 + msg[pos]
    return ".".join(labels)


def _tls(payload: bytes, tls: dict[str, Any]) -> None:
    pos = 0
    while pos + 9 <= len(payload) and payload[pos] in (20, 21, 22, 23) and payload[pos + 1] == 3:
        length = struct.unpack(">H", payload[pos + 3:pos + 5])[0]
        body = payload[pos + 5:pos + 5 + length]
        if len(body) < length:
            break  # record continues in the next segment or was cut by the snaplen
        if payload[pos] == 22 and body:
            if body[0] == 1:
                tls["client_hello"] += 1
            elif body[0] == 2:
                tls["server_hello"] += 1
                try:
                    # ServerHello: version(2) random(32) session id, cipher(2), compression(1), extensions.
                    p = 4 + 2 + 32
                    p += 1 + body[p]
                    p += 2 + 1
                    end = p + 2 + struct.unpack(">H", body[p:p + 2])[0]
                    p += 2
                    while p + 4 <= min(end, len(body)):
                        ext, size = struct.unpack(">HH", body[p:p + 4])
                        if ext == 0x002B and body[p + 4:p + 6] == b"\x03\x04":  # supported_versions = TLS 1.3
                            tls["tls13"] = True
                        p += 4 + size
                except (IndexError, struct.error):
                    pass  # malformed Server Hello: counted, version unknown
        pos += 5 + length


def summarize(path: Path) -> dict[str, Any]:
    return summarize_bytes(path.read_bytes(), path.name)


def summarize_bytes(data: bytes, name: str = "<bytes>") -> dict[str, Any]:
    addresses: set[str] = set()
    tcp: dict[str, Any] = {"syn": 0, "syn_ack": 0, "fin": 0, "rst": 0, "retransmitted_segments": 0}
    syn_by_port: Counter[int] = Counter()
    seen: Counter[tuple[Any, ...]] = Counter()
    dns: dict[str, Any] = {"queries": 0, "rcodes": [], "names": []}
    tls: dict[str, Any] = {"client_hello": 0, "server_hello": 0, "tls13": False}
    count = 0
    for frame in _packets(data, name):
        count += 1
        if len(frame) < 34 or frame[12:14] != b"\x08\x00":
            continue  # not IPv4 (ARP and the like)
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        src, dst = str(ipaddress.ip_address(frame[26:30])), str(ipaddress.ip_address(frame[30:34]))
        addresses.update((src, dst))
        total = struct.unpack(">H", frame[16:18])[0]
        l4 = frame[14 + ihl:14 + total]  # the IP length excludes Ethernet padding
        if proto == 6 and len(l4) >= 20:
            sport, dport, seq = struct.unpack(">HHI", l4[:8])
            flags = l4[13]
            payload = l4[(l4[12] >> 4) * 4:]
            if flags & SYN and not flags & ACK:
                tcp["syn"] += 1
                syn_by_port[dport] += 1
            if flags & SYN and flags & ACK:
                tcp["syn_ack"] += 1
            tcp["fin"] += bool(flags & FIN)
            tcp["rst"] += bool(flags & RST)
            if payload or flags & (SYN | FIN):
                key = (src, dst, sport, dport, seq, flags & (SYN | FIN), len(payload))
                seen[key] += 1
                if seen[key] > 1:
                    tcp["retransmitted_segments"] += 1
            if payload:
                _tls(payload, tls)
        elif proto == 17 and len(l4) >= 8 + 12:
            sport, dport = struct.unpack(">HH", l4[:4])
            if 53 in (sport, dport):
                msg = l4[8:]
                flags = struct.unpack(">H", msg[2:4])[0]
                if flags & 0x8000:
                    dns["rcodes"].append(flags & 0x0F)
                else:
                    dns["queries"] += 1
                    dns["names"].append(_dns_name(msg, 12))
    tcp["syn_by_port"] = dict(syn_by_port)
    return {"file": name, "packets": count, "addresses": sorted(addresses), "tcp": tcp, "dns": dns, "tls": tls}


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        print(json.dumps(summarize(Path(arg)), indent=2))
