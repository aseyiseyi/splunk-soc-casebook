# Splunk SOC Investigation Casebook

Full incident investigations in **Splunk Enterprise** using the **Boss of the SOC (BOTS) v1** dataset, a real attack dataset published by Splunk. Each case is worked the way a SOC (Security Operations Center) analyst would: form a hypothesis, prove it with SPL (Search Processing Language), confirm it with a second data source, and document it.

## Environment
* Splunk Enterprise 10.6 on a Windows 11 laptop
* BOTS v1 "attack only" dataset (955,807 events, 22 sourcetypes)
* Data sources used: Splunk Stream (HTTP), Suricata IDS (Intrusion Detection System), Sysmon, Fortigate firewall

## Cases
| Case | Incident | Verdict | Highlights |
|---|---|---|---|
| [CASE-001](reports/CASE-001-web-defacement.md) | Website defacement of imreallynotbatman.com | Critical, confirmed breach | Brute force traced to the winning password with `rex`, web shell process chain from Sysmon, full timeline, MITRE ATT&CK mapping |

## SPL Cheat Sheet
[spl-cheatsheet.md](spl-cheatsheet.md): every query used in these investigations, grouped by purpose, with notes on why each one works.

## Skills demonstrated
* Writing SPL with `stats`, `rex`, `where`, `table`, `values()` and time functions
* Correlating network evidence (web traffic, IDS) with endpoint evidence (Sysmon)
* Extracting fields from raw JSON and XML when automatic extraction fails
* Building an attack timeline and mapping it to MITRE ATT&CK
* Hash based malware triage with VirusTotal
* Writing root cause analysis and detection recommendations

## Credits
Dataset: [Splunk BOTS v1](https://github.com/splunk/botsv1), released by Splunk under CC0.
