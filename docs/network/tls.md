# TLS 1.3 in the lab capture

`network-lab/pcaps/tls13-handshake.pcap` is one `openssl s_client -tls1_3` connection from
172.30.0.51 to an `openssl s_server` on 172.30.0.50:8443 with a throwaway self-signed
certificate for `server.vigil.test`. See [TCP/IP](tcp-ip.md) for how to run tshark. The suite,
version and record header values below are saved in `artifacts/network/tshark-fields.txt`.

```text
tshark -r /p/tls13-handshake.pcap
tshark -r /p/tls13-handshake.pcap -Y tls.handshake -T fields -e frame.number -e tls.handshake.type -e tls.handshake.extensions.supported_version -e tls.handshake.ciphersuite
```

| Question | Answer |
|---|---|
| Where does TLS start? | Frame 4, the Client Hello, right after the TCP handshake in frames 1 to 3. |
| What server name does the client ask for? | `server.vigil.test`, in the SNI extension of frame 4. SNI travels in clear text. |
| Which cipher suites does the client offer? | 0x1302, 0x1303 and 0x1301 (TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256, TLS_AES_128_GCM_SHA256). |
| How do you know the server chose TLS 1.3? | The Server Hello in frame 6 carries supported_versions 0x0304. Its record header still says TLS 1.2 (0x0303). The Client Hello record says 0x0301. Both values are kept for compatibility. The extension is the field to read. |
| Which suite did the server pick? | 0x1302, TLS_AES_256_GCM_SHA384, in frame 6. |
| Why is the certificate not visible? | In TLS 1.3 everything after the Server Hello is encrypted. Frame 6 shows the certificate and Finished messages only as "Application Data" records. |
| What is the Change Cipher Spec in frames 6 and 8? | A dummy record kept for middlebox compatibility. TLS 1.3 does not use it. |

`tools/pcap_summary.py` reports one Client Hello, one Server Hello and `tls13: true` for this file.
