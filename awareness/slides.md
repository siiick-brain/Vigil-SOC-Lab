---
marp: true
theme: default
paginate: true
header: "ExampleCorp Security Awareness | Lab Training"
footer: "Lab use only - not for production"
---

# Security Awareness Workshop

ExampleCorp Security Team
Lab Training Session - 60 minutes

---

# Agenda

1. Why security awareness matters (5 min)
2. Phishing: how to spot it (15 min)
3. Password hygiene (10 min)
4. Incident reporting (10 min)
5. Live scenario cards (15 min)
6. Quiz and Q&A (5 min)

---

# Why Awareness Matters

Attackers target people, not just systems.

- 90% of breaches start with a phishing email (fictional lab statistic for illustration)
- Credentials are the most traded item in underground forums
- A single reported suspicious email can stop a campaign

Your actions matter more than any technical control.

---

# How Phishing Works

An attacker sends an email that looks legitimate to trick you into:

- Clicking a link to a fake login page
- Opening a malicious attachment
- Replying with credentials or personal data

The email may impersonate your bank, HR, IT or a supplier.

---

# Phishing Red Flags

1. Unexpected urgency ("Act now or your account will be closed")
2. Sender address does not match the display name
3. Hover shows a URL different from the link text
4. Generic greeting ("Dear Customer")
5. Spelling and grammar errors
6. Unusual attachment types (.exe, .js, .vbs, .iso)
7. Requests for credentials, payment or personal data

---

# Phishing Example: What to Check

```
From: IT-Support <no-reply@examplecorp-helpdesk.example>
To: you@examplecorp.example
Subject: URGENT: Password Expiry

Your password expires today. Click here to reset it.
[Reset Password] -> http://malicious-site.example/reset
```

Red flags: external domain, urgency, link mismatch.

---

# Password Hygiene

Use a passphrase, not a single word.

- Good: `correct-horse-battery-staple` (four random words)
- Bad: `Summer2024!` (predictable pattern)

Rules:
- Minimum 12 characters
- Unique per site or system
- Use a password manager
- Never share with colleagues or IT

---

# Multi-Factor Authentication

MFA stops stolen passwords from being enough.

Types in use at ExampleCorp (fictional):
- TOTP app (preferred): Authenticator app on your phone
- Hardware key: YubiKey or similar
- Push notification: approve on your phone

If you receive an unexpected MFA prompt, deny it and report it immediately.

---

# Incident Reporting

You are not in trouble for reporting a suspicious event.

Report when you:
- Clicked a suspicious link
- Entered credentials on an unexpected page
- Received an MFA prompt you did not request
- Found an unfamiliar USB device

How to report: email security@examplecorp.example or use the internal portal.
Time matters. Report within one hour.

---

# What Happens After You Report

1. Security team acknowledges within 15 minutes
2. Analyst reviews the email or event
3. If confirmed malicious: credentials reset, endpoint isolated
4. You get an update within two hours

You will never be blamed for reporting in good faith.

---

# Scenario Card Exercise

You will work in pairs on scenario cards.

Each card describes an event. Decide:
- Is this suspicious?
- What action do you take?
- Who do you tell?

Five minutes per card. We review together.

---

# Quiz

Ten questions. Write your answers.

We review together at the end.
No grade. This is for learning.

---

# Key Takeaways

- Slow down when an email creates urgency
- Check the sender address, not just the display name
- Hover before you click
- Report first, ask questions after
- Use a password manager and MFA everywhere

Thank you. Questions?

---

# Resources

- `awareness/handouts/phishing-red-flags.md` - printable checklist
- `awareness/handouts/password-hygiene.md` - passphrase guide
- `awareness/handouts/reporting-procedure.md` - step-by-step reporting
- `awareness/quiz.md` - quiz with answers
- `awareness/feedback-form.md` - session feedback
