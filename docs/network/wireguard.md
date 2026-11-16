# WireGuard lab

`network-lab/wireguard/run_tunnel.py` starts two peers on the internal lab network, builds
a tunnel between them with the kernel WireGuard module and records the result in
`artifacts/network/wireguard-run.txt`. Keys are generated inside the throwaway containers
and passed to `wg` by file. `wg show` prints them as `private key: (hidden)`.

| Item | Value |
|---|---|
| Gateway | 172.30.0.60, tunnel address 10.100.0.1, protected network 10.200.0.0/24 on a dummy interface |
| Analyst | 172.30.0.61, tunnel address 10.100.0.2 |
| Split tunnel | The analyst sends only 10.100.0.1/32 and 10.200.0.0/24 to the gateway (`allowed ips`). The connected 10.100.0.0/24 route on `wg0` carries nothing else, because WireGuard drops traffic outside AllowedIPs |
| MTU | 1420 (see the MTU note in `network-lab/wireguard/rotation.md`) |

## Recorded run

The artifact starts with its UTC timestamp (`== recorded 2026-11-15T22:50:07+00:00`).

| Check | Result in `artifacts/network/wireguard-run.txt` |
|---|---|
| Handshake | `latest handshake: 3 seconds ago` on the analyst |
| Tunnel ping | 3 packets to 10.200.0.1, 0% packet loss |
| Split routes | `10.200.0.1 dev wg0` and `172.30.0.20 dev eth0` |
| Interface | `wg0 ... mtu 1420` |
| Key rotation | After a new analyst key and a peer swap on the gateway: 3 packets with 0% packet loss and a new handshake. Only the new analyst key is listed as a gateway peer |

The key procedure and the MTU arithmetic are in `network-lab/wireguard/rotation.md`.
The config files in `network-lab/wireguard/` are templates with placeholders.
