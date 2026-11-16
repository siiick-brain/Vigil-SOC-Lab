# Investigation timeline: [short name]

The sections follow the order DFIR-LABS uses for each lab (title, difficulty, description, handout,
author, solution, contact), mapped to an investigation timeline. Replace every `[...]`.

## Severity

- Severity at the time of writing: [Critical P1 | High P2 | Medium P3 | Low P4]
- Linked incident report: `[ir/incidents/...]`

## Scope

- Window (UTC): [start] to [end]
- Hosts in scope: [host names and lab addresses]
- Sources searched: [Wazuh alerts, archives, Zeek logs, Falco events, nginx access log]
- Sources not available: [name each one and say why]

## Evidence

| File | What it holds | SHA-256 |
| --- | --- | --- |
| `[alerts JSON exported from the indexer]` | Input to `tools/build_timeline.py` | [hash] |
| `[saved indexer query]` | The query that produced the export | [hash] |

Build the alert rows with:

```text
python -m tools.build_timeline --input [alerts.json] --output [timeline.md] --start [ISO-8601] --end [ISO-8601]
```

## Analyst

- Built by: [role]
- Date (UTC): [YYYY-MM-DD]

## Timeline

The first seven columns come from `tools/build_timeline.py` unchanged. The analyst fills in Phase
and Note. Add rows for actions taken by responders and mark them `responder` in the Agent column.

| Timestamp | Agent | Rule ID | Level | Source IP | Actor | Description | Phase | Note |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| [ISO-8601] | [agent] | [rule] | [level] | [address] | [account] | [rule description] | [Reconnaissance, Initial access, Execution, Persistence, Containment or Recovery] | [what this row means for the investigation] |

## Open questions

- [a gap in the timeline, the source that would fill it and who can get it]

## Handover

- Handed to: [role and time]
- Next check: [the search to rerun and when]
