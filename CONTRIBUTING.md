# Contributing

Changes should remain within the project scope and preserve the isolated lab design.

## Checks

Run the relevant tests and the prose style check before proposing a change:

```powershell
python -m pytest
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/check-style.ps1 -Path .
```

Do not add real credentials, personal data or traffic captures from a real network. Keep service ports bound to localhost. Do not weaken a test to make a change pass.
