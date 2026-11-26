# AI-Based Intrusion Detection - Alert Report

**Generated:** 2026-11-26T20:32:02+00:00  
**Disclaimer:** Indicative technical mapping for security triage only. It is not legal advice and does not determine liability or reporting obligations. Statutory references, especially national cybercrime law, must be confirmed with qualified legal counsel and the current version of the cited instrument.

## Summary

| Metric | Value |
| --- | --- |
| Total flows analysed | 8,000 |
| Flagged anomalies | 2,720 |
| Anomaly rate | 34.00% |
| Decision threshold | 0.3547 |

### Severity breakdown

| Severity | Count |
| --- | ---: |
| Critical | 45 |
| High | 1384 |
| Medium | 1291 |

### Detected categories

| Category | Count |
| --- | ---: |
| dos | 1373 |
| probe | 957 |
| r2l | 11 |
| u2r | 45 |
| unknown | 334 |

### Compliance framework coverage

| Framework | Mappings |
| --- | ---: |
| GDPR | 2720 |
| HIPAA Security Rule | 56 |
| ISO/IEC 27001:2022 | 2765 |
| MITRE ATT&CK | 2731 |
| NIST CSF 2.0 | 5384 |
| PCI DSS v4.0 | 2386 |
| PECA 2016 (Pakistan) | 2720 |

## Alert overview

| Alert | Flow row | Severity | Source | Category | Score | MITRE |
| --- | ---: | --- | --- | --- | ---: | --- |
| IDS-00000 | 0 | High | both | dos | 0.3796 | T1498 |
| IDS-00002 | 2 | High | both | dos | 0.3745 | T1498 |
| IDS-00004 | 4 | Medium | both | probe | 0.3924 | T1046 |
| IDS-00005 | 5 | High | both | dos | 0.3794 | T1498 |
| IDS-00008 | 8 | High | isolation_forest | dos | 0.3728 | T1498 |
| IDS-00009 | 9 | Medium | isolation_forest | unknown | 0.3634 | Unclassified |
| IDS-00011 | 11 | High | both | dos | 0.3796 | T1498 |
| IDS-00012 | 12 | High | both | dos | 0.3640 | T1498 |
| IDS-00014 | 14 | High | isolation_forest | dos | 0.3776 | T1498 |
| IDS-00015 | 15 | Medium | isolation_forest | unknown | 0.3557 | Unclassified |
| IDS-00018 | 18 | High | both | dos | 0.3657 | T1498 |
| IDS-00019 | 19 | High | both | dos | 0.3795 | T1498 |
| IDS-00020 | 20 | Medium | isolation_forest | probe | 0.3661 | T1046 |
| IDS-00027 | 27 | High | both | dos | 0.3783 | T1498 |
| IDS-00029 | 29 | High | both | dos | 0.3837 | T1498 |
| IDS-00033 | 33 | High | both | dos | 0.3660 | T1498 |
| IDS-00037 | 37 | Medium | isolation_forest | unknown | 0.3619 | Unclassified |
| IDS-00040 | 40 | High | both | dos | 0.3621 | T1498 |
| IDS-00041 | 41 | High | both | dos | 0.3789 | T1498 |
| IDS-00042 | 42 | Medium | isolation_forest | unknown | 0.3697 | Unclassified |
| IDS-00043 | 43 | High | both | dos | 0.3796 | T1498 |
| IDS-00050 | 50 | High | both | dos | 0.3666 | T1498 |
| IDS-00056 | 56 | High | both | dos | 0.3777 | T1498 |
| IDS-00057 | 57 | Critical | classifier | u2r | 0.3170 | T1068 |
| IDS-00061 | 61 | High | both | dos | 0.3776 | T1498 |
| ... | | | | | 25 more alerts in JSON |

## Detailed alerts

### IDS-00000 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3796** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; protocol_type is 'private' while typical traffic uses 'http'; service is 'REJ' while typical traffic uses 'SF'; flag is '0' while typical traffic uses '0'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0231 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| protocol_type | private | http | +0.0153 | protocol_type is 'private' while typical traffic uses 'http' |
| service | REJ | SF | +0.0126 | service is 'REJ' while typical traffic uses 'SF' |
| flag | 0.00 | 0 | +0.0112 | flag is '0' while typical traffic uses '0' |
| srv_serror_rate | 1.000 | 0.000 | +0.0070 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00002 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3745** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; protocol_type is 'private' while typical traffic uses 'http'; flag is '0' while typical traffic uses '0'; service is 'RSTO' while typical traffic uses 'SF'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0227 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| protocol_type | private | http | +0.0151 | protocol_type is 'private' while typical traffic uses 'http' |
| flag | 0.00 | 0 | +0.0111 | flag is '0' while typical traffic uses '0' |
| service | RSTO | SF | +0.0089 | service is 'RSTO' while typical traffic uses 'SF' |
| srv_serror_rate | 1.000 | 0.000 | +0.0071 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00004 - Medium - probe

Reconnaissance / port scanning. Anomaly score **0.3924** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; protocol_type is 'private' while typical traffic uses 'http'; service is 'REJ' while typical traffic uses 'SF'; flag is '0' while typical traffic uses '0'; dst_host_diff_srv_rate is 0.64 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0231 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| protocol_type | private | http | +0.0152 | protocol_type is 'private' while typical traffic uses 'http' |
| service | REJ | SF | +0.0139 | service is 'REJ' while typical traffic uses 'SF' |
| flag | 0.00 | 0 | +0.0116 | flag is '0' while typical traffic uses '0' |
| dst_host_diff_srv_rate | 0.640 | 0.000 | +0.0085 | dst_host_diff_srv_rate is 0.64 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1046 | Network Service Discovery |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | DE.AE-02 | Analysis is performed to understand event activity |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(a) | Pseudonymisation and encryption |
| PECA 2016 (Pakistan) | s.3 | Unauthorised access to information system or data |

**Recommended response**

- Correlate the scan source with authorised vulnerability scanners and asset inventory.
- Review exposed services and tighten perimeter rules if exposure is unnecessary.
- Monitor the source for follow-on intrusion attempts.

### IDS-00005 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3794** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; protocol_type is 'private' while typical traffic uses 'http'; service is 'REJ' while typical traffic uses 'SF'; flag is '0' while typical traffic uses '0'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0231 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| protocol_type | private | http | +0.0153 | protocol_type is 'private' while typical traffic uses 'http' |
| service | REJ | SF | +0.0126 | service is 'REJ' while typical traffic uses 'SF' |
| flag | 0.00 | 0 | +0.0112 | flag is '0' while typical traffic uses '0' |
| srv_serror_rate | 1.000 | 0.000 | +0.0070 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00008 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3728** (threshold 0.3547); classifier confidence 57%; fired by **isolation_forest**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; flag is '0' while typical traffic uses '0'; service is 'REJ' while typical traffic uses 'SF'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000; diff_srv_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0221 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| flag | 0.00 | 0 | +0.0121 | flag is '0' while typical traffic uses '0' |
| service | REJ | SF | +0.0118 | service is 'REJ' while typical traffic uses 'SF' |
| srv_serror_rate | 1.000 | 0.000 | +0.0074 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |
| diff_srv_rate | 1.000 | 0.000 | +0.0069 | diff_srv_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00009 - Medium - unknown

Unclassified anomalous behaviour. Anomaly score **0.3634** (threshold 0.3547); classifier confidence 39%; fired by **isolation_forest**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; flag is '0' while typical traffic uses '0'; service is 'REJ' while typical traffic uses 'SF'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000; payload entropy is 3.85 versus a normal baseline of 5.40.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0221 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| flag | 0.00 | 0 | +0.0126 | flag is '0' while typical traffic uses '0' |
| service | REJ | SF | +0.0120 | service is 'REJ' while typical traffic uses 'SF' |
| srv_serror_rate | 1.000 | 0.000 | +0.0077 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |
| payload_entropy | 3.85 | 5.40 | +0.0059 | payload entropy is 3.85 versus a normal baseline of 5.40 |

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

### IDS-00011 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3796** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; protocol_type is 'private' while typical traffic uses 'http'; service is 'REJ' while typical traffic uses 'SF'; flag is '0' while typical traffic uses '0'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0231 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| protocol_type | private | http | +0.0153 | protocol_type is 'private' while typical traffic uses 'http' |
| service | REJ | SF | +0.0126 | service is 'REJ' while typical traffic uses 'SF' |
| flag | 0.00 | 0 | +0.0112 | flag is '0' while typical traffic uses '0' |
| srv_serror_rate | 1.000 | 0.000 | +0.0070 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00012 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3640** (threshold 0.3547); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: dst_host_serror_rate is 1.00 compared with a normal baseline of 0.000; serror_rate is 1.00 compared with a normal baseline of 0.000; flag is '0' while typical traffic uses '0'; srv_count is 1 connections in the observation window; normal baseline is 0; service is 'S0' while typical traffic uses 'SF'.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| dst_host_serror_rate | 1.000 | 0.000 | +0.0168 | dst_host_serror_rate is 1.00 compared with a normal baseline of 0.000 |
| serror_rate | 1.000 | 0.000 | +0.0117 | serror_rate is 1.00 compared with a normal baseline of 0.000 |
| flag | 0.00 | 0 | +0.0116 | flag is '0' while typical traffic uses '0' |
| srv_count | 1 | 0 | +0.0071 | srv_count is 1 connections in the observation window; normal baseline is 0 |
| service | S0 | SF | +0.0044 | service is 'S0' while typical traffic uses 'SF' |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00014 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.3776** (threshold 0.3547); classifier confidence 45%; fired by **isolation_forest**.

**Explanation:** Primary drivers: rerror_rate is 1.00 compared with a normal baseline of 0.000; flag is '0' while typical traffic uses '0'; service is 'REJ' while typical traffic uses 'SF'; srv_serror_rate is 0.50 compared with a normal baseline of 0.000; diff_srv_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| rerror_rate | 1.000 | 0.000 | +0.0230 | rerror_rate is 1.00 compared with a normal baseline of 0.000 |
| flag | 0.00 | 0 | +0.0133 | flag is '0' while typical traffic uses '0' |
| service | REJ | SF | +0.0122 | service is 'REJ' while typical traffic uses 'SF' |
| srv_serror_rate | 0.500 | 0.000 | +0.0081 | srv_serror_rate is 0.50 compared with a normal baseline of 0.000 |
| diff_srv_rate | 1.000 | 0.000 | +0.0068 | diff_srv_rate is 1.00 compared with a normal baseline of 0.000 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1498 | Network Denial of Service |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | RS.MA-02 | Alerts are triaged |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(b) | Availability and resilience of processing systems |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |

**Recommended response**

- Confirm the source IP and rule out a legitimate traffic spike.
- Apply upstream rate limiting and SYN-flood protection.
- Preserve flow and firewall logs for the incident timeline.
- Escalate to incident response if service availability is degraded.

### IDS-00015 - Medium - unknown

Unclassified anomalous behaviour. Anomaly score **0.3557** (threshold 0.3547); classifier confidence 41%; fired by **isolation_forest**.

**Explanation:** Primary drivers: flag is '0' while typical traffic uses '0'; protocol_type is 'telnet' while typical traffic uses 'http'; rerror_rate is 0.50 compared with a normal baseline of 0.000; service is 'RSTO' while typical traffic uses 'SF'; srv_serror_rate is 1.00 compared with a normal baseline of 0.000.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | 0.00 | 0 | +0.0119 | flag is '0' while typical traffic uses '0' |
| protocol_type | telnet | http | +0.0104 | protocol_type is 'telnet' while typical traffic uses 'http' |
| rerror_rate | 0.500 | 0.000 | +0.0097 | rerror_rate is 0.50 compared with a normal baseline of 0.000 |
| service | RSTO | SF | +0.0084 | service is 'RSTO' while typical traffic uses 'SF' |
| srv_serror_rate | 1.000 | 0.000 | +0.0070 | srv_serror_rate is 1.00 compared with a normal baseline of 0.000 |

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

Detailed sections are limited to 10 alerts; see `alerts.json` for all 50.
