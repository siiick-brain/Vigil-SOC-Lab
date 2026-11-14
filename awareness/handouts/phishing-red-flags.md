# Phishing Red Flags

Quick reference card. Keep at your desk or in your inbox folder.

## Before You Click

| Signal | What to check |
|---|---|
| Sender address | Does the domain after `@` match the company it claims to be? |
| Display name | Display names can be faked. Check the raw address. |
| Urgency | Urgent threats ("act now") are a pressure tactic. Slow down. |
| Greeting | Generic greetings ("Dear Customer") suggest a mass campaign. |
| Link destination | Hover over the link. Does the URL match where you expect to go? |
| Attachments | Did you request this file? Unexpected attachments are high risk. |
| Grammar | Poor spelling or awkward phrasing is a warning sign. |

## Header Fields to Check

Open the original message headers (View > Message Source or similar).

- `From:` vs `Return-Path:` mismatch means the envelope sender differs from the displayed address.
- `Reply-To:` pointing to a different domain is a red flag.
- `Received:` chain starting from an unexpected country or provider is suspicious.
- `Authentication-Results:` shows SPF, DKIM and DMARC pass or fail.

## High-Risk Attachment Types

Treat these with extra caution regardless of source:

`.exe`, `.js`, `.vbs`, `.bat`, `.cmd`, `.ps1`, `.iso`, `.img`, `.lnk`, `.hta`

PDF and Office files can also carry macros or exploits. Confirm the sender out of band before opening.

## What to Do

1. Do not click any links in the email.
2. Do not open attachments.
3. Do not reply.
4. Forward the email as an attachment to security@examplecorp.example.
5. Delete the original from your inbox.

If you already clicked: report immediately. Time matters more than embarrassment.
