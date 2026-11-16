# WireGuard key generation and rotation

## Generate keys

```sh
docker run --rm -v "$PWD/network-lab/wireguard:/wg" vigil-lab/wireguard:0.1.0 sh /wg/gen-keys.sh /wg/keys
```

The script writes both key pairs and filled `gateway.conf` and `analyst.conf` to
`network-lab/wireguard/keys/` with mode 600. Git ignores that directory. Use the configs from
`keys/`. Never paste a key into the tracked templates, a chat, a ticket or a commit.

## Rotate a key

Rotate every 90 days, when a person with access leaves, or at once after a suspected leak.
Rotate one peer at a time so the tunnel is down only briefly.

1. On the peer being rotated, make a new key pair and load the private key:

   ```sh
   umask 077; wg genkey > /tmp/wg.key; wg pubkey < /tmp/wg.key
   wg set wg0 private-key /tmp/wg.key
   ```

2. On the other peer, replace the old public key with the new one:

   ```sh
   wg set wg0 peer <old public key> remove
   wg set wg0 peer <new public key> allowed-ips 10.100.0.2/32
   ```

3. Check that traffic flows and that a new handshake appears:

   ```sh
   ping -c 3 10.200.0.1
   wg show wg0
   ```

4. Write the new keys into the configs in `keys/` so a restart keeps them, then delete the old key files.

`network-lab/wireguard/run_tunnel.py` performs steps 1 to 3 against live peers and records the
result in `artifacts/network/wireguard-run.txt`.

## MTU note

WireGuard wraps each packet in UDP. Over IPv4 the outer headers add 60 bytes (20 IPv4,
8 UDP, 32 WireGuard). Over IPv6 they add 80 bytes (40 IPv6, 8 UDP, 32 WireGuard). The
common setting of 1420 is the 1500-byte Ethernet MTU minus the IPv6 case, so it also works
over IPv4. If the path to the other peer has a smaller MTU, lower the tunnel MTU by the
same amount. A ping that must not be fragmented checks it:

```sh
ping -M do -s 1392 10.100.0.1   # 1392 + 8 ICMP + 20 IPv4 = 1420
```

## Kernel module or wireguard-go

The lab uses the kernel WireGuard module, which the Docker Desktop kernel provides
(`ip link add wg0 type wireguard` succeeds). On a host without the module, the userspace
`wireguard-go` implementation provides the same `wg0` interface through a TUN device.
Install it from the distribution packages at a pinned version rather than from source.
