# Scenario Cards

Print and cut. One set per pair for the scenario exercise.

---

## Card 1: The IT Password Reset

You receive this email:

```
From: IT Helpdesk <it-support@examplecorp-helpdesk.example>
Subject: ACTION REQUIRED: Your password expires in 2 hours
Body:  Your ExampleCorp password will expire today.
       Click here to reset it: [Reset My Password]
```

The link URL is `http://resetpw.examplecorp-portal.example/change`.

**Questions:**
1. What red flags do you see?
2. What do you do?
3. Who do you tell?

**Expected answers:** Sender domain mismatch, urgency, URL mismatch. Do not click. Report to security.

---

## Card 2: The Unexpected Invoice

You receive a PDF attachment from `accounts@supplier-examplecorp.example`.
Subject: "Invoice #4821 - Please approve by EOD".
You handle supplier payments, so this could be legitimate.
The PDF is password protected and the password is in the email body.

**Questions:**
1. Is this suspicious? Why or why not?
2. What would you do before opening the PDF?
3. If you opened it and macros tried to run, what do you do?

**Expected answers:** Password-protected attachments and urgency are red flags. Confirm with the supplier by phone before opening. If macros run, disconnect from the network and call security immediately.

---

## Card 3: The Midnight MFA Push

You are asleep. At 02:30 your phone buzzes with an MFA approval request for your work email.
You did not try to log in.

**Questions:**
1. What does this tell you?
2. What do you do right now, at 02:30?
3. What do you do in the morning?

**Expected answers:** Someone has your password and is trying to log in. Deny the push immediately. In the morning: change your password, report the incident and check your account for unexpected activity.

---

## Card 4: The USB Drive

A USB drive is left on the desk in the meeting room. It has a handwritten label: "Project Files - Open Me".

**Questions:**
1. What is the risk of plugging it in?
2. What do you do with the drive?
3. Who should know about it?

**Expected answers:** Plugging in unknown USB drives can silently install malware. Do not plug it in. Hand it to your manager or security. The security team will examine it safely.

---

## Card 5: The Colleague Who Changed

A colleague sends you a Slack message: "Hey, can you approve this wire transfer quickly?
Our MD needs it done before the bank closes. I'll explain later."
They attach a form with banking details you do not recognise.

**Questions:**
1. What attack technique does this resemble?
2. What do you do before approving anything?
3. Would the urgency change your answer?

**Expected answers:** Business email compromise or account takeover. Never transfer money or approve unusual requests without an out-of-band phone confirmation with the person. Urgency is a pressure tactic designed to bypass that check.
