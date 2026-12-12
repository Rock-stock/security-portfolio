# Phishing Email Analyser

A Python tool that triages a suspicious email (`.eml` file) the way a SOC analyst does. It extracts the key headers, checks SPF/DKIM/DMARC results, finds the real sender IP, collects and defangs indicators (links and attachment hashes), flags common phishing tricks, and checks indicators against threat-intelligence services.

**Why I built it:** at UST I triaged 10–50 user-reported phishing emails a week, checking sender reputation with Cisco Talos and blocking malicious IPs and domains on Cisco Secure Email Gateway. This project automates the same triage workflow and lets me practise on real phishing samples.

## Usage

```
python phish_analyser.py samples/practice-01.eml
```

`samples/practice-01.eml` is a harmless, made-up phishing email for testing. All its domains use the reserved `.example` domain and its IPs are documentation addresses.

## Progress

- [ ] Milestone 1: key headers
- [ ] Milestone 2: SPF, DKIM and DMARC results
- [ ] Milestone 3: real sender IP from the Received chain
- [ ] Milestone 4: links and attachment hashes (defanged)
- [ ] Milestone 5: red-flag detection
- [ ] Milestone 6: reputation checks (AbuseIPDB, VirusTotal)
- [ ] Milestone 7: Markdown report output
- [ ] Milestone 8: analysis of real phishing samples, with write-ups in [`investigations/`](../../investigations/)
- [ ] Milestone 9 (optional): AI-generated plain-English summary

Step-by-step build notes: [`TASKS.md`](TASKS.md)

## Safety

- The tool only reads emails as text. It never opens attachments or visits links.
- Real phishing samples are kept out of this repository (`samples/real/` is git-ignored).
- All indicators in reports and write-ups are defanged (`hxxp://bad[.]example`).
- API keys live in a local `.env` file that is never committed.

## Skills this project covers

Phishing analysis · email authentication (SPF, DKIM, DMARC) · IOC extraction · threat intelligence · Python
