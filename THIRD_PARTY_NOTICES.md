# Third-party notices

This repository references third-party software, data and images. The full list of every source with
its link and licence is in [docs/references.md](docs/references.md). The notices below cover material
that is fetched, rendered or shown by the project.

## SecLists

- Source: <https://github.com/danielmiessler/SecLists>
- Licence: MIT Licence
- Copyright: (c) 2024 Daniel Miessler
- Usage: `scripts/fetch_wordlist.py` retrieves a small top-100 credential sample from commit `913b327317496d062bcc7cace524aaad8a693be2` for local SSH brute force detection testing. The list is not committed.

## Wazuh

- Source: <https://github.com/wazuh/wazuh>
- Licence: GNU General Public License version 2 (release 4.14.9)
- Usage: Detection rules and decoders are developed against Wazuh 4.x documentation and tested with the Wazuh manager container. Screenshots in `docs/images/` show the Wazuh dashboard of the local lab.

## Cowrie

- Source: <https://github.com/cowrie/cowrie>
- Licence: BSD 3-Clause Licence (release 3.1.12, source revision 484021d)
- Copyright: (c) 2009-2024 Upi Tamminen, Michel Oosterhof
- Usage: the pinned `cowrie/cowrie:3.1.12` image runs unmodified as the lab SSH honeypot. `lab/cowrie/launch.py`
  is original to this project; it starts the image's Cowrie and narrows its download blocklist at run time.
  No Cowrie source is copied into this repository.

## MITRE ATT&CK

- Source: <https://attack.mitre.org/>
- Licence: ATT&CK terms of use (royalty-free)
- Notice: © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- Usage: technique and tactic identifiers in the rules, the coverage matrix and the Navigator layer.

## Rendering tools (not redistributed)

- HyperFrames 0.9.6 (Apache-2.0) rendered `docs/media/explainer.mp4`; the composition loads GSAP 3.15.0 (GreenSock standard no-charge licence) at render time.
- Marp CLI 4.5.1 (MIT) renders `awareness/slides.md` to `artifacts/awareness/slides.pdf`.
- OWASP ZAP (Apache-2.0) produced the reports in `artifacts/web/`.
