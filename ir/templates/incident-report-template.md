# Incident report: [short name]

The sections follow the order DFIR-LABS uses for each lab (title, difficulty, description, handout,
author, solution, contact), mapped to an incident report. Replace every `[...]`. Keep facts you can
point to in an artifact; write "Not verified" with the reason for anything else.

## Severity

- Severity: [Critical P1 | High P2 | Medium P3 | Low P4]
- Why this severity: [the fact that decided it, for example a login succeeded after failures]
- Status: [Open | Contained | Closed]

## Description

[Two to four sentences: what was seen, on which host, from which address and when it started.
State whether this is a lab exercise. Name no real people.]

- Detection: [rule ID, level and time of the first alert]
- Affected hosts: [host name and lab address]
- Affected accounts: [lab account names]

## Evidence

Every file the findings rely on. Record the SHA-256 when the file is copied out of the lab.

| File | What it holds | SHA-256 |
| --- | --- | --- |
| `[artifacts/...]` | [alert export, log excerpt, pcap or timeline] | [hash] |

- Indexer query used for the export: `[path to the saved query]`
- Timeline: `[path to the file built with tools/build_timeline.py]` (see `investigation-timeline-template.md`)

## Analyst

- Prepared by: [role, for example SOC analyst on shift]
- Reviewed by: [role]
- Report date (UTC): [YYYY-MM-DD]

## Findings

Answer each question with what the evidence shows and where it shows it. Add questions as needed.

### 1. How did the activity start?

- Answer: [finding]
- Evidence: [file and line, alert ID or timeline row]
- How it was found: [query, command or tool run]

### 2. What did the actor reach or change?

- Answer: [finding]
- Evidence: [file and line, alert ID or timeline row]
- How it was found: [query, command or tool run]

### 3. Is the activity still going on?

- Answer: [finding]
- Evidence: [alert search after containment, with its time window]
- How it was found: [query, command or tool run]

### 4. What was done to contain and recover?

- Actions: [steps from ir/checklists/containment-checklist.md, with times]
- Result: [what checks confirmed the action worked]

### 5. What would have caught it sooner?

- Detection gap: [rule, log source or threshold that was missing]
- Follow-up: [task or rule change, with an owner role]

## Escalation and contacts

- Escalated to: [role and time, or "not escalated" with the reason]
- Tickets: [ticket key from the Jira mock or the real project]
- Post-incident review: [link to the filled `ir/post-incident-review-template.md`]
