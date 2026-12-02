# Detections

Detection rules I wrote and tested by simulating the attack myself. One file per rule, named `platform-technique-short-name` (for example `sentinel-T1110-brute-force-then-success.md`).

| Rule | Platform | ATT&CK | Tested with | Result |
|---|---|---|---|---|
| _coming soon_ | | | | |

## Rule file format

```markdown
# Rule name

- **Platform:** Microsoft Sentinel (KQL) / Splunk (SPL) / Wazuh
- **ATT&CK:** Tactic – Technique (ID)
- **Data source:** e.g. Windows Security events 4625/4624
- **Severity:** Low / Medium / High

## Logic
What the rule looks for and why it indicates malicious activity.

## Query
(paste the query)

## How I tested it
The command or Atomic Red Team test used to trigger it, and a screenshot of the alert.

## False positives and tuning
Legitimate activity that could trigger it and how it was tuned.
```
