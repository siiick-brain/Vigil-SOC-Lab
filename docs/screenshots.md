# Screenshots

`scripts/capture-all.ps1` makes every automated image and prints Captured, Skipped or Failed for
each. Terminal images are rendered from real command output (the raw text sits next to each image
as a `.txt` file); web images are Playwright screenshots of the running lab. Nothing is drawn or
edited. The full list with Present or Missing status is in [images/README.md](images/README.md).

OCR is not used (pytesseract is not installed). Before each capture the command output or the page
text is checked for real email addresses, this computer's hostname, the home folder path, the account
name and token patterns. No image is written when one is found. A failed capture keeps the
existing image.

## Lab pages

| Image | Shows |
| --- | --- |
| [wazuh-overview](images/wazuh-overview.png) | Both agents active and the last 24 hours of alerts by severity |
| [wazuh-agents](images/wazuh-agents.png) | web01 (Ubuntu) and db01 (Rocky) enrolled and active |
| [wazuh-security-events](images/wazuh-security-events.png) | Threat Hunting dashboard over the last 24 hours |
| [wazuh-mitre](images/wazuh-mitre.png) | Alerts by ATT&CK tactic and technique |
| [wazuh-alerts-by-tactic](images/wazuh-alerts-by-tactic.png) | Saved visualization of lab rule alerts (`rule.groups:vigil`) by tactic, built by `scripts/capture_web.py` |
| [wazuh-web-attacks](images/wazuh-web-attacks.png) | Rules 100120 to 100122 in Discover |
| [wazuh-rule-alert-detail](images/wazuh-rule-alert-detail.png) | One rule 100100 alert expanded |
| [wazuh-discover-timeline](images/wazuh-discover-timeline.png) | Alert timeline in Discover |
| [mailpit-inbox](images/mailpit-inbox.png) | The five training mails in the local Mailpit |
| [phishing-training-page](images/phishing-training-page.png) | The training page (no input fields) |
| [zap-report-summary](images/zap-report-summary.png) | ZAP baseline report |

Terminal images are listed in [images/README.md](images/README.md).

## Taken by hand: Wireshark

| Image | Shows |
| --- | --- |
| [wireshark-tcp-handshake](images/wireshark-tcp-handshake.png) | Frames 1 to 3: SYN, SYN ACK, ACK, with the SYN flag expanded |
| [wireshark-dns](images/wireshark-dns.png) | Frame 4: NXDOMAIN answer, reply code No such name (3) |
| [wireshark-tls-clienthello](images/wireshark-tls-clienthello.png) | Frame 4: TLS 1.3 Client Hello with server_name `server.vigil.test` |

These three need the Wireshark GUI. Open each file from the repository so the title bar shows only
the file name, keep the window at about 1440 by 900 and save the PNG under `docs/images/` (under
500 KB). Then run `python scripts/images_index.py` and `scripts/check-readme-images.ps1`.

1. `wireshark-tcp-handshake.png`: open `network-lab/pcaps/tcp-handshake.pcap`. Apply the display
   filter `tcp.stream eq 0`. Select frame 1 and expand Transmission Control Protocol so the SYN flag
   shows. Frames 1 to 3 should read SYN, SYN ACK and ACK.
2. `wireshark-dns.png`: open `network-lab/pcaps/dns.pcap`. Apply `dns`. Select a response whose Info
   column ends in `No such name` and expand Domain Name System so the reply code shows NXDOMAIN.
3. `wireshark-tls-clienthello.png`: open `network-lab/pcaps/tls13-handshake.pcap`. Apply
   `tls.handshake.type == 1`. Expand Transport Layer Security, Handshake Protocol: Client Hello and
   the server_name extension so `server.vigil.test` shows.

## Needs your login or a public repository

- Slack and Jira (`slack-alert`, `slack-resolved`, `jira-ticket`, `jira-done`): run
  `python scripts/save_login.py`, log in, then set the four `VIGIL_*_URL` values described in
  `scripts/capture_integrations.py` and rerun `scripts/capture-all.ps1`. The saved session in
  `private/auth/` is a credential; delete it afterwards.
- GitHub (`ci-green`, `readme-top`, `contributors`): rerun `scripts/capture-all.ps1` after the
  repository is public.
