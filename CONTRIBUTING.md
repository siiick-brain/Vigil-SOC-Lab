# Contributing

Changes should remain within the project scope and preserve the isolated lab design.

## Setup after cloning

```powershell
git config core.hooksPath scripts/hooks
```

This turns on the project's commit hooks: `pre-commit` scans the staged changes with gitleaks and
`commit-msg` checks the author and the title format. Keep editor and assistant folders out of git
with your clone's local `.git/info/exclude`; the shared `.gitignore` lists only project files.

## Checks

Run the relevant tests and the prose style check before proposing a change:

```powershell
python -m pytest
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check-style.ps1 -Path .
```

Do not add real credentials, personal data or traffic captures from a real network. Keep service ports bound to localhost. Do not weaken a test to make a change pass.
