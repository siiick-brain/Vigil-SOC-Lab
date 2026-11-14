# Security Awareness Quiz

Ten questions. Write your answer for each. We review together at the end.
No grade. This is a learning exercise.

## Questions

**1.** You receive an email claiming to be from ExampleCorp IT asking you to reset your password.
The sender address is `it-support@examplecorp-helpdesk.example`.
Is this suspicious? What is the first thing you check?

**2.** You hover over a link in an email. The link text says "ExampleCorp Portal" but the URL
shown at the bottom of the browser is `http://portal-examplecorp.malicious.example/login`.
What do you do?

**3.** You get an MFA push notification on your phone at 11 pm. You are not trying to log in.
What does this likely mean and what do you do?

**4.** A colleague sends you a password-protected ZIP file and the password in a separate email.
You were not expecting it. What do you do?

**5.** Which of these passwords is strongest?
- A. `Tr0ub4dor&3`
- B. `correct-horse-battery-staple`
- C. `Summer2024!`
- D. `P@$$w0rd`

**6.** You click a link in an email and realise immediately it looked wrong. You close the tab.
Is that enough? What else should you do?

**7.** A phishing email gets through the spam filter. What is the first thing you should do with it?

**8.** What information should you include when you report a security incident?

**9.** Why is it bad to reuse the same password on multiple sites?

**10.** You find a USB drive in the car park with a label that says "Salary Data Q3".
What do you do?

---

## Answers

**1.** Yes, it is suspicious. The sender domain is `examplecorp-helpdesk.example`, not
`examplecorp.example`. First check the raw sender address, not the display name.

**2.** Do not click. The URL does not match the expected destination. The link is deceptive.
Report the email to security@examplecorp.example.

**3.** An attacker likely has your password and is trying to get you to approve their login
(MFA fatigue attack). Deny the push immediately. Report it and change your password.

**4.** Do not open the attachment. Confirm with the colleague using a different channel
(phone or Slack, not reply to the email) that they sent it and why.
If you cannot confirm, report it to security.

**5.** B. `correct-horse-battery-staple`. Four random words give far more entropy than
short complex patterns. The passphrase is also easier to remember.

**6.** No. Closing the tab may not be enough if the page loaded malicious scripts.
Report the incident immediately. The security team can check for signs of compromise
and reset credentials if needed.

**7.** Do not click any links or open attachments. Forward it as an attachment to
security@examplecorp.example with a note about where you received it.

**8.** What happened, when it happened (time and date), which device or account was involved
and any screenshots you can safely take.

**9.** One breach at any service exposes your credentials everywhere you reused that password.
Attackers test stolen credentials against many services automatically (credential stuffing).

**10.** Do not plug it in. Hand it to your manager or the security team.
Plugging in an unknown USB device can install malware automatically, even without opening any files.
