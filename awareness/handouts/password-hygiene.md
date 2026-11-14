# Password Hygiene

## Passphrases

A passphrase is four or more random words joined by hyphens or spaces.

Good: `correct-horse-battery-staple`
Good: `river lamp comet desk`
Bad: `Password123!` (predictable pattern)
Bad: `Summer2024` (year-based, easy to guess)

A four-word passphrase from a dictionary of 2000 common words has more entropy than a
complex eight-character password. It is also easier to remember and type.

## Rules

| Rule | Reason |
|---|---|
| Minimum 12 characters | Shorter passwords fall to brute-force in hours on modern hardware. |
| Unique per site and system | One breach should not unlock everything else you use. |
| Never share with colleagues | Your password is an identity token. Sharing it breaks accountability. |
| Never share with IT | Legitimate support staff never need your password. |
| Do not write it on paper near your screen | Physical access is a real threat vector. |

## Password Manager

A password manager generates and stores unique high-entropy passwords for every account.
You remember one strong master passphrase. The manager remembers the rest.

Options used in lab exercises: Bitwarden (open source, self-hostable).

Steps to get started:

1. Install Bitwarden from the official site.
2. Create an account with a strong master passphrase (five or more random words).
3. Enable two-factor authentication on the Bitwarden account itself.
4. Import or manually add your existing accounts.
5. Use the browser extension to auto-fill.

## Multi-Factor Authentication

Enable MFA on every account that supports it. Preference order:

1. Hardware security key (YubiKey or similar) - most resistant to phishing
2. TOTP app (Authy or similar) - generates a rotating six-digit code
3. Push notification - convenient but vulnerable to MFA fatigue attacks

If you receive an MFA push you did not trigger, deny it and report it immediately.
An attacker who has your password will spam push requests hoping you will approve one by mistake.

## Rotation

Change your password when:
- You suspect it was exposed (data breach, phishing)
- You shared it accidentally
- An account shows unrecognised logins

Routine calendar rotation (every 90 days) is not required if you use a strong unique password
and have MFA enabled. Forced rotation leads users to predictable increments (e.g. `Summer2024` to `Summer2025`).
