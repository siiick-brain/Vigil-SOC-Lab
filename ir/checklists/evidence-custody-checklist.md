# Chain of custody checklist

Maintain this form for every digital artifact acquired during an investigation.

## Artifact information

- Case identifier: 
- Item number: 
- Description of evidence: 
- Source host / container: 
- Acquisition timestamp (UTC): 
- Acquisition tool used: 
- SHA-256 hash at acquisition: 

## Custody log

| Date and time | Released by | Received by | Purpose of transfer | Verified SHA-256 match |
|---|---|---|---|---|
| | | | Initial collection | Yes / No |
| | | | Forensic analysis | Yes / No |
| | | | Secure evidence storage | Yes / No |

## Storage and integrity verification

- Evidence stored on read-only mounted volume.
- Storage directory access restricted to authorized incident responders.
- Final disposition: archived under `artifacts/` with accompanying integrity hash.
