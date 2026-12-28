# Phishing Email Analyzer

Reads a saved `.eml` file and explains why it looks suspicious.

Python 3 only, no extra packages.

## What it finds

- SPF, DKIM and DMARC failures
- Reply-To and Return-Path domains that differ from the sender
- Links that show one site but open another
- Risky attachments, with SHA-256 hashes for lookups
- IP address links, link shorteners, punycode domains and urgent language

## Usage

```bash
python3 phishing_analyzer.py samples/phishing.eml
```

Output with the included sample data:

```
Subject: Urgent: your account will be suspended
From:    Example Bank Support <support@mail-alerts.example.net>
Verdict: LIKELY PHISHING (score 100/100)
  - link text shows www.bank.example but opens 203[.]0[.]113[.]50
  - link uses an IP address instead of a name
  - DMARC failed
  - Reply-To domain (collect.example.org) differs from sender (mail-alerts.example.net)
  - SPF failed
  - urgent or threatening language
  URL: hxxp://203[.]0[.]113[.]50/login
  URL: hxxps://www[.]bank[.]example
```

Run the tests with `python3 -m unittest`.

## Good to know

- Works offline. It never opens links or attachments.
- URLs are defanged in the report.
- Trust the Authentication-Results header only if your own mail server added it.

MITRE ATT&CK: T1566.001, T1566.002
