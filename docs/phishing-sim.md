# Phishing simulation

A lab exercise that sends training emails for the fictional company ExampleCorp to a local Mailpit server. No real people, addresses or brands are involved.

## Scope and ethics

- All emails go to the Mailpit SMTP server at `172.30.0.40:1025` on the internal lab network, which has no route out. No email leaves the lab.
- The Mailpit web UI is published on `127.0.0.1:8025` through the host-access bridge, which has masquerading disabled. SMTP port 1025 is not published to the host.
- Every address uses the reserved `.example` domain, for example `trainee@examplecorp.example`. `tests/test_training_domains.py` fails if a non-reserved domain appears in the training content.
- The emails contain no real brand names or logos.
- The training page (`training-page/index.html`) has no input fields. It explains the red flags and collects no data.
- `send_training.py` accepts only `vigil-mailpit` or `172.30.0.40`. A live send also requires the name to resolve to `172.30.0.40` and then connects to that address. Loopback and other lab hosts are refused, as tested in `tests/test_phishing_send.py`.

## Files

| File | Purpose |
|---|---|
| `emails/01-password-expiry.eml` | Credential-harvesting password reset email |
| `emails/02-invoice-attachment.eml` | Malicious invoice with a password-protected attachment |
| `emails/03-mfa-fatigue.eml` | Explains the MFA fatigue attack pattern |
| `emails/04-ceo-fraud.eml` | Business email compromise with a Reply-To mismatch |
| `emails/05-usb-drop.eml` | Explains the USB drop social engineering technique |
| `send_training.py` | Sends the emails to Mailpit; refuses other SMTP hosts |
| `training-page/index.html` | Static explanation page with no input fields |
| `tools/eml_analyzer.py` | Reports SPF, DKIM and DMARC results, Reply-To mismatch, URLs and attachment hashes |

## Running the simulation

1. Start Mailpit: `docker compose --env-file .env --file lab/compose.yml up -d mailpit`
2. Send the training emails from a container on the lab network. The host cannot reach Mailpit SMTP.

   ```powershell
   docker run --rm --network vigil-soc-lab --entrypoint python3 -e MAILPIT_SMTP_HOST=vigil-mailpit -v "${PWD}/phishing-sim:/sim:ro" vigil-lab/json-app:0.1.0 /sim/send_training.py
   ```

3. Open `http://127.0.0.1:8025` in a browser, or query the API:

   ```powershell
   curl.exe -s http://127.0.0.1:8025/api/v1/messages
   ```

4. List the emails without sending: `python phishing-sim/send_training.py --dry-run`. A dry run works on the host because it checks the host name without resolving it.

## Recorded run

On 2026-11-14 (UTC, after moving all addresses to `.example`) the command in step 2 printed `sent` for all 5 files and the Mailpit API reported `messages_count 5`. The same command with `MAILPIT_SMTP_HOST=172.30.0.20` (web01) exited 1 with the outside-the-lab-network error. From the host, `http://127.0.0.1:8025/livez` returned 200 and port 1025 did not answer.

## Analyzing emails

```powershell
python tools/eml_analyzer.py phishing-sim/emails/
```

The output is JSON with each email's authentication verdicts, Reply-To mismatches, defanged URLs and attachment hashes.

## Metrics template

Fill this in only from a recorded run.

| Metric | Value | Run date | Evidence |
|---|---|---|---|
| Emails sent | | | |
| Delivered to Mailpit | | | |
| Training page opened | | | |
| Reports received | | | |

## Example metrics (synthetic)

These numbers are invented to show the format. Never present them as real data.

| Metric | Synthetic value | Label |
|---|---|---|
| Emails sent | 5 | Synthetic |
| Delivered to Mailpit | 5 | Synthetic |
| Training link clicked (simulated) | 2 | Synthetic |
| Click rate | 40% | Synthetic |
| Incidents reported | 3 | Synthetic |
| Report rate | 60% | Synthetic |

## Safety checklist

- [x] The sender refuses every SMTP host except the lab Mailpit (`tests/test_phishing_send.py` and the recorded run)
- [x] The training page has no input fields (checked by reading the HTML)
- [x] Training content uses only reserved domains (`tests/test_training_domains.py`)
- [x] No real brand names or logos
- [x] Mailpit UI published only on `127.0.0.1:8025`; SMTP not published (`tests/test_lab_stack.py` and the recorded run)
- [x] Every subject carries the `[TRAINING]` label
- [x] Every email body states it is a lab exercise
