# Measurement Plan

This document defines how to track the effectiveness of the security awareness workshop.
All data is aggregated and anonymised. No individual scores are recorded.

## Metrics

| Metric | Collection method | Target | Frequency |
|---|---|---|---|
| Quiz median score | Facilitator tallies at end of session | 7 out of 10 | Per session |
| Phishing simulation click rate | `phishing-sim/send_training.py` report | Less than 10% | Quarterly |
| Phishing simulation report rate | Mailpit inbox count vs sent count | Greater than 80% | Quarterly |
| Incident reports submitted | Count from security ticket system | Trend up quarter on quarter | Quarterly |
| Feedback score (Q1) | Tally from feedback forms | 80% rate useful or very useful | Per session |
| Confidence shift (Q4) | Tally from feedback forms | 80% more confident | Per session |

## Data Collection Procedure

### After each session

1. Count the quiz sheets. Tally the score for each question.
2. Record the median score and question pass rate in the table below.
3. Count feedback forms. Tally each question.
4. Shred the forms after tallying.

### After each phishing simulation

1. Run `phishing-sim/send_training.py --dry-run` to confirm the email count.
2. Run the simulation on the lab Mailpit instance.
3. Count how many simulated recipients clicked the training link.
4. Count how many reported the email to the security alias.
5. Record rates in the table below.

## Results Log

| Date | Session type | Participants | Quiz median | Click rate | Report rate | Notes |
|---|---|---|---|---|---|---|
| Planned | Initial workshop | TBD | Not verified | Not verified | Not verified | First run pending lab deployment |

## Improvement Triggers

If the quiz median falls below 6 out of 10, review quiz answers with the full group and
schedule a follow-up session within four weeks.

If the phishing click rate exceeds 20%, run a targeted micro-training on phishing red flags
within two weeks.

If the report rate falls below 60%, check that the reporting channels are well known and
that previous reporters received timely responses.

## Privacy Notes

- Quiz sheets are anonymous. Do not ask participants to put their names on them.
- Feedback forms are anonymous. Collect and tally without reading aloud.
- Phishing simulation results are reported as aggregate rates only. No individual names
  appear in any log or report.
- Lab data only. ExampleCorp is fictional. No real employee data is processed.
