# Phishing and social engineering policy

- Version: 1.0.0
- Review date: 2026-11-06
- Next review: 2027-11-06
- Organization: ExampleCorp (fictional)

## Purpose

This policy establishes standards for identifying, reporting and mitigating social engineering attempts, including phishing attacks and credential harvesting campaigns.

## Scope

All employees, contractors, email communications and messaging systems used within ExampleCorp.

## Roles

- All Employees: Inspect emails for deceptive indicators, avoid clicking unverified links and report suspicious messages.
- Security Awareness Lead: Conduct periodic educational workshops and coordinate simulated phishing exercises.
- SOC Responders: Analyze reported email artifacts (`.eml` headers) and update defensive filters.

## Requirements

1. Reporting obligation:
   - Personnel must report suspicious emails to `security@examplecorp.local` or via the dedicated reporting button.
   - Suspicious emails must not be forwarded directly to colleagues without defensive defanging.
2. Simulated training exercises:
   - The security team will conduct scheduled training simulations using local mail infrastructure (Mailpit).
   - Simulations must be educational and safe: no real brands, no credential harvesting fields and no real external transmission.
   - Simulated training pages must clearly display red flags and explain indicators of compromise.
3. Message authentication inspection:
   - Responders will evaluate SPF, DKIM and DMARC headers from `Authentication-Results` to verify sender legitimacy.
   - Any message with failed authentication claiming to represent internal leadership will be flagged as an active attack.
4. Corrective training:
   - Personnel who click simulated links will be enrolled in brief follow-up educational sessions. Simulations will never be used for punitive employment actions.

## Exceptions

No exceptions to phishing reporting obligations are permitted.

## Enforcement

Repeated deliberate failure to follow basic social engineering reporting guidelines will lead to mandatory coaching and restricted email capabilities.
