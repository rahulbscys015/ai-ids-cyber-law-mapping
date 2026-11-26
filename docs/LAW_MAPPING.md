# Cyber law and compliance mapping

## Purpose

This module converts a technical alert into the language used by incident responders, auditors and legal teams. It answers three questions for each alert:

1. Which adversary technique does this resemble?
2. Which control frameworks and statutory obligations are relevant?
3. What should the analyst do next?

## Disclaimer

> This is indicative technical triage support, not legal advice. It does not determine liability, breach status or reporting obligations. Statutory references must be checked against the current version of the relevant law and confirmed with qualified counsel. PECA references are provided because the author works in Pakistan; they are not a substitute for a legal opinion.

## Coverage

| Framework | References used | Typical trigger |
| --- | --- | --- |
| MITRE ATT&CK | T1498, T1046, T1110, T1078, T1068, T1071, T1041, T1048, T1027, Unclassified | Attack category or payload characteristics |
| NIST CSF 2.0 | DE.CM-01, DE.AE-02, PR.AA-05, PR.DS-02, RS.MA-02 | Monitoring, analysis, identity and data protection |
| ISO/IEC 27001:2022 | A.8.16, A.8.7, A.8.12, A.8.5, A.8.2, A.8.18 | Monitoring, malware, DLP, authentication, privilege |
| PCI DSS v4.0 | Req 8.3, Req 8.3.1, Req 10.6, Req 7.2 | Access control, credential attacks, alert review |
| GDPR | Art. 32(1)(a), Art. 32(1)(b), Art. 33 | Security of processing and 72-hour breach notification |
| HIPAA Security Rule | 164.312(a)(1), 164.312(a)(2)(ii), 164.312(e)(1) | Access control, privilege management, transmission security |
| PECA 2016 (Pakistan) | s.3, s.4, s.5, s.7, s.23 | Unauthorised access, transmission, interference, malicious code |

## Rule structure

`config/law_rules.json` has three top-level sections:

```text
disclaimer          Text reproduced in every report
categories          One entry per attack class: mappings[] + response_actions[]
feature_triggers    Condition -> additional mappings[]
```

A category mapping entry has four fields:

| Field | Meaning |
| --- | --- |
| `framework` | Framework or statute name |
| `reference` | Control, article or section identifier |
| `title` | Short human-readable requirement |
| `rationale` | Why this alert is relevant to that requirement |

A feature trigger uses simple numeric or string comparisons:

```json
{
  "condition": {"feature": "failed_logins", "operator": ">=", "value": 5},
  "mappings": [ ... ]
}
```

Supported operators: `>=`, `<=`, `>`, `<`, `==`.

## Category-to-obligation summary

| Detected behaviour | Primary technical concern | Example obligations |
| --- | --- | --- |
| DoS | Availability of services | NIST DE.CM-01, ISO A.8.16, GDPR Art. 32(1)(b), PECA s.5 |
| Probe | Reconnaissance before intrusion | MITRE T1046, NIST DE.AE-02, PECA s.3 |
| R2L | Credential compromise | MITRE T1110/T1078, PCI Req 8.3, HIPAA 164.312(a)(1), PECA s.3 |
| U2R | Privilege escalation | ISO A.8.2/A.8.18, PCI Req 7.2, GDPR Art. 32(1)(b) |
| C2 beacon | Malware communication | MITRE T1071, ISO A.8.7, GDPR Art. 32(1)(a), PECA s.23 |
| Exfiltration | Loss of data | MITRE T1041/T1048, ISO A.8.12, GDPR Art. 33, PECA s.4/s.7 |

## Notification note

GDPR Article 33 is mapped to exfiltration and to alerts with very large outbound transfers. A technical alert does **not** by itself establish that a personal-data breach has occurred. The DPO/legal team must make that determination, and the 72-hour clock starts when the controller becomes aware of a breach, not when an IDS fires.

## Customisation

To add a framework or adjust a mapping:

1. Edit `config/law_rules.json`.
2. Add an entry to the relevant category's `mappings` array, or add a new `feature_triggers` rule.
3. Run `python -m pytest -q` to confirm the test suite still passes.
4. Re-run detection; no model retraining is required.

Mappings are deduplicated by `(framework, reference)`, so a feature trigger that repeats a category mapping will not produce a duplicate row.

## Source notes

- NIST Cybersecurity Framework 2.0 (2024), categories DE and PR/RS.
- ISO/IEC 27001:2022 Annex A controls.
- PCI DSS v4.0 requirements 7, 8 and 10.
- Regulation (EU) 2016/679 (GDPR), Articles 32 and 33.
- HIPAA Security Rule, 45 CFR 164.312.
- Prevention of Electronic Crimes Act 2016 (Pakistan), sections 3, 4, 5, 7 and 23. Section numbering for malicious code reflects the post-2025 amendment; verify the current text before operational use.
- MITRE ATT&CK Enterprise techniques.

## Blocking and local enforcement note

Block rules in `config/block_rules.json` are technical triage controls. They can
match source/destination IP, source/destination port, protocol, service, TCP
flag or any text key, then either block the flow inside the local capture or
raise an alert only. The dashboard also generates Windows `netsh` and Linux
`iptables` commands for administrator/root review.

A block decision is **not** a legal determination. Before enforcing a block in
production, confirm the organisation's authorisation, privacy notices,
retention policy and applicable law. PECA, GDPR, HIPAA and PCI references in an
alert do not by themselves authorise interception, disclosure or service
denial. The application never applies generated firewall commands
automatically; that deliberate boundary keeps human accountability explicit.
