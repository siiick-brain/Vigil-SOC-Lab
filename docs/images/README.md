# Images

Terminal images are rendered from captured command output without editing the text. The raw
unwrapped capture sits next to each image as a `.txt` file. Web images are screenshots of the
running lab taken by Playwright. No image is drawn, mocked or edited. `scripts/capture-all.ps1`
makes all of them; `scripts/check-readme-images.ps1` fails when a document links a missing image.

Privacy: OCR is not used (pytesseract is not installed). Instead the command output or the page
text is checked before capture for real email addresses, this computer's hostname, the home folder
path, the account name and token patterns. Nothing is written when one is found. Avatars and
mail links are blurred with CSS on web pages.

## Web pages

Made by: python scripts/capture_web.py

| Image | Status |
| --- | --- |
| [wazuh-overview.png](wazuh-overview.png) | Present |
| [wazuh-agents.png](wazuh-agents.png) | Present |
| [wazuh-security-events.png](wazuh-security-events.png) | Present |
| [wazuh-mitre.png](wazuh-mitre.png) | Present |
| [wazuh-rule-alert-detail.png](wazuh-rule-alert-detail.png) | Present |
| [wazuh-discover-timeline.png](wazuh-discover-timeline.png) | Present |
| [wazuh-alerts-by-tactic.png](wazuh-alerts-by-tactic.png) | Present |
| [wazuh-web-attacks.png](wazuh-web-attacks.png) | Present |
| [mailpit-inbox.png](mailpit-inbox.png) | Present |
| [phishing-training-page.png](phishing-training-page.png) | Present |
| [zap-report-summary.png](zap-report-summary.png) | Present |

## Terminal output

Made by: python scripts/terminal_shot.py (via scripts/capture-all.ps1)

| Image | Status |
| --- | --- |
| [logtest-pass.png](logtest-pass.png) | Present |
| [authlog-analysis.png](authlog-analysis.png) | Present |
| [timeline-output.png](timeline-output.png) | Present |
| [hunt-results.png](hunt-results.png) | Present |
| [alert-tuning-table.png](alert-tuning-table.png) | Present |
| [eml-analysis.png](eml-analysis.png) | Present |
| [wg-show.png](wg-show.png) | Present |
| [iptables-rules.png](iptables-rules.png) | Present |
| [tshark-tcp.png](tshark-tcp.png) | Present |
| [tshark-dns.png](tshark-dns.png) | Present |
| [tshark-tls.png](tshark-tls.png) | Present |
| [nmap-scan.png](nmap-scan.png) | Present |
| [zeek-conn.png](zeek-conn.png) | Present |
| [falco-alerts.png](falco-alerts.png) | Present |
| [tests-green.png](tests-green.png) | Present |
| [secret-scan.png](secret-scan.png) | Present |
| [skills-report.png](skills-report.png) | Present |

## Integrations (needs your Slack and Jira login)

Made by: python scripts/save_login.py, then python scripts/capture_integrations.py

| Image | Status |
| --- | --- |
| slack-alert.png | Missing |
| slack-resolved.png | Missing |
| jira-ticket.png | Missing |
| jira-done.png | Missing |

## GitHub (after the repository is public)

Made by: python scripts/capture_github.py

| Image | Status |
| --- | --- |
| ci-green.png | Missing |
| readme-top.png | Missing |
| contributors.png | Missing |

## Wireshark (taken by hand)

Made by: Steps in docs/screenshots.md

| Image | Status |
| --- | --- |
| [wireshark-tcp-handshake.png](wireshark-tcp-handshake.png) | Present |
| [wireshark-dns.png](wireshark-dns.png) | Present |
| [wireshark-tls-clienthello.png](wireshark-tls-clienthello.png) | Present |

## Media

Made by: HyperFrames (`docs/media/explainer/`), see the README.

| Image | Status |
| --- | --- |
| [explainer.gif](../media/explainer.gif) (kept in `docs/media/`) | Present |
