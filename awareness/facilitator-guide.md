# Facilitator Guide

Security awareness workshop for ExampleCorp (fictional lab organisation).
Duration: 60 minutes. Audience: all staff. Max group size: 20.

This is a lab training exercise. All company names, emails and scenarios are fictional.

## Before the Session

- Print one scenario card set per pair (`awareness/scenario-cards.md`)
- Print one quiz sheet per participant (`awareness/quiz.md`)
- Print handouts: phishing red flags, password hygiene, reporting procedure
- Confirm the projector shows `awareness/slides.md` rendered via Marp CLI or VS Code Marp extension
- Have blank paper and pens available

## 60-Minute Agenda

| Time | Activity | Notes |
|---|---|---|
| 0:00 - 0:05 | Welcome and agenda | Introduce yourself. State the lab-only scope. |
| 0:05 - 0:20 | Phishing slides and demo | Walk through slides 4-8. Show a real phishing header dissection using the sample in `awareness/handouts/phishing-red-flags.md`. |
| 0:20 - 0:30 | Password hygiene | Slides 9-10. Show a password manager demo (use Bitwarden demo vault, not real credentials). |
| 0:30 - 0:40 | Incident reporting | Slides 11-13. Walk through the reporting flow. |
| 0:40 - 0:55 | Scenario card exercise | Pairs work through two cards each. Facilitator rotates and listens. Review each card with the group. |
| 0:55 - 1:00 | Quiz and Q&A | Participants self-score. Collect feedback forms. |

## Facilitator Notes

### Phishing section

Point out that the example domain `examplecorp-helpdesk.example` is different from `examplecorp.example`.
Ask the group: "What is the first thing you check when you see an unexpected security email?"
Expected answer: the sender domain.

Emphasise that clicking by accident is not a firing offence. Reporting fast is what matters.

### Password section

Do not ask participants to share or type their real passwords at any point.
The passphrase example (`correct-horse-battery-staple`) is from the XKCD 936 cartoon, which is in the public domain. Credit it.

### Scenario exercise

Circulate during the exercise. Push pairs to articulate why they made each decision.
Common mistakes to watch for:
- Assuming a sender is legitimate because the display name looks right
- Deciding not to report because "it was probably nothing"
- Thinking IT will be angry if you report a false positive

### After the session

- Tally quiz scores anonymously and record the median in `awareness/measurement-plan.md`
- File completed feedback forms
- Note any questions you could not answer and research them before the next session
- Schedule a follow-up phishing simulation within two weeks using `phishing-sim/`

## Materials Checklist

- [ ] Slides rendered and tested on the projector
- [ ] Scenario cards printed (one set per pair)
- [ ] Quiz sheets printed (one per participant)
- [ ] Handouts printed (three per participant)
- [ ] Feedback forms printed (one per participant)
- [ ] Password manager demo account ready
