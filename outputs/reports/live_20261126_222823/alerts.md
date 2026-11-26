# AI-Based Intrusion Detection - Alert Report

**Generated:** 2026-11-26T22:28:23+00:00  
**Disclaimer:** Indicative technical triage only. Legal mappings are not legal advice. Live traffic has no ground truth; live alerts use bounded relative triage and performance figures shown in live mode come from the reference model evaluation.

## Summary

| Metric | Value |
| --- | --- |
| Total flows analysed | 11 |
| Flagged anomalies | 1 |
| Anomaly rate | 9.09% |
| Decision threshold | 0.5376 |

### Severity breakdown

| Severity | Count |
| --- | ---: |
| Medium | 1 |

### Detected categories

| Category | Count |
| --- | ---: |
| unknown | 1 |

### Compliance framework coverage

| Framework | Mappings |
| --- | ---: |
| GDPR | 1 |
| ISO/IEC 27001:2022 | 1 |
| MITRE ATT&CK | 1 |
| NIST CSF 2.0 | 2 |
| PECA 2016 (Pakistan) | 1 |

## Alert overview

| Alert | Flow row | Severity | Source | Category | Score | MITRE |
| --- | ---: | --- | --- | --- | ---: | --- |
| IDS-00004 | 4 | Medium | relative_live | unknown | 0.5376 | Unclassified |

## Detailed alerts

### IDS-00004 - Medium - unknown

Unclassified anomalous behaviour. Anomaly score **0.5376** (threshold 0.5376); classifier confidence 59%; fired by **relative_live**.

**Explanation:** Primary drivers: payload entropy is 5.44 versus a normal baseline of 2.58.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| payload_entropy | 5.44 | 2.58 | +0.0063 | payload entropy is 5.44 versus a normal baseline of 2.58 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | Unclassified | Behaviour requires analyst classification |
| NIST CSF 2.0 | DE.AE-02 | Analysis is performed to understand event activity |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| GDPR | Art. 32 | Security of processing |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Triage the alert manually and enrich source and destination indicators.
- Correlate with EDR and authentication telemetry before closing.
- Feed confirmed false positives back into model retraining.

