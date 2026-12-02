# Home SOC Lab

A self-built lab for generating, collecting and detecting attacker activity.

## Architecture
_(add a diagram here)_

| Component | Role | Specs |
|---|---|---|
| Ubuntu VM | Wazuh manager, indexer and dashboard | |
| Windows VM | Monitored endpoint: Sysmon + Wazuh agent + Atomic Red Team | |

## Setup notes
Step-by-step notes on installation and configuration, including the Sysmon config used.

## Detection coverage
Attacks simulated with Atomic Red Team, and whether the lab detected them.

| ATT&CK technique | Atomic test | Detected by default? | Custom rule added? | Notes |
|---|---|---|---|---|
| T1053.005 Scheduled Task | | | | |
| T1136.001 Local Account | | | | |
| T1059.001 PowerShell | | | | |
| T1547.001 Registry Run Keys | | | | |
| T1082 System Information Discovery | | | | |

## Vulnerability scanning
Scan results, prioritisation (CVSS, EPSS, CISA KEV) and before/after remediation evidence.
