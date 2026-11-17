# Scorecard

Version 0.1.0, 2026-11-18. Every status below comes from a run or a file in this repository. Nothing
here claims production readiness, compliance or that a clean scan proves the lab is secure.

## Skills gate

`scripts/verify-skills.ps1 -Strict` on 2026-11-17 23:45 UTC with the lab running: 23 Pass, 0 Fail, 0 Not verified (exit code 0). Check 22 reads owner-held evidence that is not in git, so a fresh clone shows it as Not verified.

Full report: [artifacts/skills-report.md](skills-report.md) (also [docs/skills-evidence.md](../docs/skills-evidence.md)).

## Project items

| # | Item | Status | Evidence |
| --- | --- | --- | --- |
| 1 | Wazuh lab stack | Done | `lab/compose.yml`; agents active (gate check 1) |
| 2 | Log ingestion and normalization | Done | `docs/normalization.md`; logtest samples (gate check 2) |
| 3 | Detection rules | Done | 23 rules, 22 sample sets; `analysisd -t` passes |
| 4 | ATT&CK mapping | Done | `docs/attack-coverage.md`; Navigator layer |
| 5 | Simulations with target refusal | Done | 8 of 8 end-to-end scenarios (`docs/e2e-results.md`) |
| 6 | Alert tuning | Done | `docs/tuning.md` (5 to 0 per window) |
| 7 | Threat hunts | Done | six hunts; five found activity in the end-to-end window |
| 8 | Auth log analysis | Done | `tools/auth_log_analyzer.py` and tests |
| 9 | Incident response | Done | `ir/`; exercise built from real alerts |
| 10 | Slack and Jira routing | Done; live verified once | `docs/live-verification.md` (SCRUM-9, 2026-11-17) |
| 11 | Risk assessment | Done | `risk/`; report tests |
| 12 | Policies | Done | seven policies with required headings |
| 13 | Awareness workshop | Done | `awareness/`; `artifacts/awareness/slides.pdf` |
| 14 | Phishing simulation | Done | five mails in Mailpit; refusal tests |
| 15 | Networking lab (pcaps, firewall, WireGuard) | Done | `docs/network/`; `artifacts/network/` |
| 16 | Zeek | Done | counts match tshark; rules pass logtest |
| 17 | Falco | Done | `docs/falco.md`; rules 100117 to 100119 raised |
| 18 | Web attack detection | Done | 11 of 11 attacks detected; Juice Shop isolated |
| 19 | References, zero trust, IR templates | Done | `docs/references.md`; `docs/zero-trust.md`; `ir/templates/` |
| 20 | Python quality and CI | Done locally; CI not yet run | ruff, mypy strict, 86% coverage; `.github/workflows/ci.yml` |
| 21 | Docs and ADRs | Done | `README.md`; `docs/README.md`; `docs/adr/` |
| 22 | Explainer media | Done | `docs/media/explainer.mp4` (38 s); GIF 1.2 MB |
| 23 | Screenshots | 32 of 39 present | `docs/images/README.md` |
| 24 | Skills gate | Done | `scripts/verify-skills.ps1` |
| 25 | Repository standard and scorecard | Done | this file; `tests/test_repo_standard.py` |

## Clean-up checks (2026-11-17 and 2026-11-18)

| Check | Result |
| --- | --- |
| Unique authors and committers | 1 author, 1 committer |
| Co-authored-by trailers | 0 |
| Tracked tooling or key files | none (`git ls-files -ci --exclude-standard` empty; no hidden tool folders) |
| Tool names in history | none in commit messages; no tool file ever tracked |
| gitleaks over all history | no leaks found |
| Style script | 0 warnings |
| Fresh clone outside OneDrive | README paths present; `init-env` and `docker compose config` work; suite 474 passed, 65 skipped, 0 failed; coverage 86% |

## Not verified, with the reason

- The GitHub Actions workflow has not run: the repository has not been pushed. Every job's commands
  passed locally.
- Starting the stack from the fresh clone was not run: it shares the running lab's Docker project name
  and certificate volumes and would replace the running lab.
- Screenshots of Slack, Jira (needs a saved login) and GitHub (needs the public repository) are missing.
- Rules 100102 and 100105 have no simulation; 100111 and 100113 had no indexed application sequence;
  100114 to 100116 (Zeek) are checked through logtest only.
- ZAP scans were not rerun after the Juice Shop network split.
- No backup and restore test; Linux `pwsh` is untested (Windows PowerShell 7 passes).
- Harness bookkeeping: items 1 to 4, 6 to 8 and 11 to 13 were reviewed at checkpoints 1 and 2 before the
  harness tracked tasks, so its item list still shows them as claimed rather than closed.
