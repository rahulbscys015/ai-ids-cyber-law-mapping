# AI-Based Intrusion Detection - Alert Report

**Generated:** 2026-11-26T02:05:41+00:00  
**Disclaimer:** Indicative technical mapping for security triage only. It is not legal advice and does not determine liability or reporting obligations. Statutory references, especially national cybercrime law, must be confirmed with qualified legal counsel and the current version of the cited instrument.

## Summary

| Metric | Value |
| --- | --- |
| Total flows analysed | 2,900 |
| Flagged anomalies | 920 |
| Anomaly rate | 31.72% |
| Decision threshold | 0.5386 |

### Severity breakdown

| Severity | Count |
| --- | ---: |
| Critical | 300 |
| High | 450 |
| Medium | 170 |

### Detected categories

| Category | Count |
| --- | ---: |
| c2_beacon | 150 |
| dos | 150 |
| exfiltration | 150 |
| probe | 150 |
| r2l | 150 |
| u2r | 150 |
| unknown | 20 |

### Compliance framework coverage

| Framework | Mappings |
| --- | ---: |
| GDPR | 1070 |
| HIPAA Security Rule | 450 |
| ISO/IEC 27001:2022 | 1520 |
| MITRE ATT&CK | 1520 |
| NIST CSF 2.0 | 1540 |
| PCI DSS v4.0 | 1048 |
| PECA 2016 (Pakistan) | 1070 |

## Alert overview

| Alert | Flow row | Severity | Source | Category | Score | MITRE |
| --- | ---: | --- | --- | --- | ---: | --- |
| IDS-00004 | 4 | Medium | both | probe | 0.5959 | T1046 |
| IDS-00007 | 7 | High | classifier | c2_beacon | 0.4436 | T1071 |
| IDS-00017 | 17 | Critical | classifier | exfiltration | 0.5124 | T1041, T1048 |
| IDS-00019 | 19 | High | both | dos | 0.6080 | T1498 |
| IDS-00025 | 25 | Medium | both | probe | 0.6080 | T1046 |
| IDS-00030 | 30 | High | classifier | c2_beacon | 0.4434 | T1071 |
| IDS-00035 | 35 | Medium | both | probe | 0.5781 | T1046 |
| IDS-00037 | 37 | High | classifier | r2l | 0.5310 | T1110, T1078 |
| IDS-00038 | 38 | High | both | dos | 0.6171 | T1498 |
| IDS-00044 | 44 | Critical | classifier | u2r | 0.5063 | T1068, T1027 |
| IDS-00048 | 48 | Critical | classifier | exfiltration | 0.4957 | T1041, T1048 |
| IDS-00049 | 49 | Medium | both | probe | 0.6024 | T1046 |
| IDS-00052 | 52 | Medium | both | probe | 0.5943 | T1046 |
| IDS-00055 | 55 | High | both | r2l | 0.5677 | T1110, T1078 |
| IDS-00063 | 63 | High | both | r2l | 0.5520 | T1110, T1078 |
| IDS-00068 | 68 | Critical | classifier | u2r | 0.4892 | T1068, T1027 |
| IDS-00074 | 74 | High | both | r2l | 0.5726 | T1110, T1078 |
| IDS-00076 | 76 | Critical | classifier | exfiltration | 0.5023 | T1041, T1048 |
| IDS-00081 | 81 | Critical | classifier | exfiltration | 0.5086 | T1041, T1048 |
| IDS-00085 | 85 | High | classifier | c2_beacon | 0.4821 | T1071 |
| IDS-00086 | 86 | High | both | dos | 0.6279 | T1498 |
| IDS-00088 | 88 | High | both | r2l | 0.5508 | T1110, T1078 |
| IDS-00105 | 105 | Medium | both | probe | 0.6134 | T1046 |
| IDS-00107 | 107 | Critical | classifier | exfiltration | 0.5339 | T1041, T1048 |
| IDS-00115 | 115 | High | classifier | r2l | 0.5151 | T1110, T1078 |
| ... | | | | | 25 more alerts in JSON |

## Detailed alerts

### IDS-00004 - Medium - probe

Reconnaissance / port scanning. Anomaly score **0.5959** (threshold 0.5386); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: flag is 'S0' while typical traffic uses 'SF'; same_srv_rate is 0.08 compared with a normal baseline of 0.809; dst_host_diff_srv_rate is 0.88 compared with a normal baseline of 0.088; diff_srv_rate is 0.68 compared with a normal baseline of 0.079; dst_host_same_srv_rate is 0.01 compared with a normal baseline of 0.792.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | S0 | SF | +0.0579 | flag is 'S0' while typical traffic uses 'SF' |
| same_srv_rate | 0.083 | 0.809 | +0.0265 | same_srv_rate is 0.08 compared with a normal baseline of 0.809 |
| dst_host_diff_srv_rate | 0.885 | 0.088 | +0.0243 | dst_host_diff_srv_rate is 0.88 compared with a normal baseline of 0.088 |
| diff_srv_rate | 0.682 | 0.079 | +0.0214 | diff_srv_rate is 0.68 compared with a normal baseline of 0.079 |
| dst_host_same_srv_rate | 0.012 | 0.792 | +0.0198 | dst_host_same_srv_rate is 0.01 compared with a normal baseline of 0.792 |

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

### IDS-00007 - High - c2_beacon

Command-and-control beaconing. Anomaly score **0.4436** (threshold 0.5386); classifier confidence 100%; fired by **classifier**.

**Explanation:** Primary drivers: session duration is 61.3s versus a normal baseline of 1.4s; count is 4 connections in the observation window; normal baseline is 9; dst_host_count is 107 connections in the observation window; normal baseline is 64; same_srv_rate is 0.97 compared with a normal baseline of 0.809; 4 distinct destination ports contacted; normal baseline is 3.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| duration | 61.27 | 1.39 | +0.0258 | session duration is 61.3s versus a normal baseline of 1.4s |
| count | 4 | 9 | +0.0135 | count is 4 connections in the observation window; normal baseline is 9 |
| dst_host_count | 107 | 64 | +0.0094 | dst_host_count is 107 connections in the observation window; normal baseline is 64 |
| same_srv_rate | 0.970 | 0.809 | +0.0079 | same_srv_rate is 0.97 compared with a normal baseline of 0.809 |
| unique_dst_ports | 4 | 3 | +0.0044 | 4 distinct destination ports contacted; normal baseline is 3 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1071 | Application Layer Protocol |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | DE.AE-02 | Analysis is performed to understand event activity |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| ISO/IEC 27001:2022 | A.8.7 | Protection against malware |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(a) | Pseudonymisation and encryption |
| PECA 2016 (Pakistan) | s.23 | Malicious code |

**Recommended response**

- Identify the beaconing host and inspect outbound destinations.
- Block the destination at the proxy or firewall and capture a memory image.
- Hunt for additional hosts exhibiting the same periodic pattern.

### IDS-00017 - Critical - exfiltration

Data exfiltration. Anomaly score **0.5124** (threshold 0.5386); classifier confidence 100%; fired by **classifier**.

**Explanation:** Primary drivers: dst_bytes is 2,248,457 bytes (1312.1x the normal baseline of 1,714 bytes); protocol_type is 'udp' while typical traffic uses 'tcp'; session duration is 16.9s versus a normal baseline of 1.4s; payload entropy is 6.29 versus a normal baseline of 4.19; serror_rate is 0.07 compared with a normal baseline of 0.017.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| dst_bytes | 2,248,457 | 1,714 | +0.0302 | dst_bytes is 2,248,457 bytes (1312.1x the normal baseline of 1,714 bytes) |
| protocol_type | udp | tcp | +0.0296 | protocol_type is 'udp' while typical traffic uses 'tcp' |
| duration | 16.95 | 1.39 | +0.0249 | session duration is 16.9s versus a normal baseline of 1.4s |
| payload_entropy | 6.29 | 4.19 | +0.0225 | payload entropy is 6.29 versus a normal baseline of 4.19 |
| serror_rate | 0.071 | 0.017 | +0.0101 | serror_rate is 0.07 compared with a normal baseline of 0.017 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1041 | Exfiltration Over C2 Channel |
| MITRE ATT&CK | T1048 | Exfiltration Over Alternative Protocol |
| NIST CSF 2.0 | PR.DS-02 | Data-in-transit protection |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| ISO/IEC 27001:2022 | A.8.12 | Data leakage prevention |
| GDPR | Art. 32(1)(a) | Security of processing |
| GDPR | Art. 33 | Notification of a personal data breach to the supervisory authority |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| HIPAA Security Rule | 164.312(e)(1) | Transmission security |
| PECA 2016 (Pakistan) | s.4 | Unauthorised copying or transmission of data |
| PECA 2016 (Pakistan) | s.7 | Unauthorised copying or transmission of critical infrastructure data |
| ISO/IEC 27001:2022 | A.8.7 | Protection against malware |
| MITRE ATT&CK | T1027 | Obfuscated Files or Information |

**Recommended response**

- Contain the source host and preserve outbound connection logs.
- Determine the data classes involved and involve the DPO and legal team.
- Assess breach-notification deadlines, including GDPR Article 33 (72 hours).
- Notify the incident commander and initiate the incident response plan.

### IDS-00019 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.6080** (threshold 0.5386); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: flag is 'S0' while typical traffic uses 'SF'; serror_rate is 0.88 compared with a normal baseline of 0.017; dst_host_serror_rate is 0.78 compared with a normal baseline of 0.017; srv_count is 639 connections in the observation window; normal baseline is 6; count is 374 connections in the observation window; normal baseline is 9.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | S0 | SF | +0.0529 | flag is 'S0' while typical traffic uses 'SF' |
| serror_rate | 0.880 | 0.017 | +0.0333 | serror_rate is 0.88 compared with a normal baseline of 0.017 |
| dst_host_serror_rate | 0.781 | 0.017 | +0.0310 | dst_host_serror_rate is 0.78 compared with a normal baseline of 0.017 |
| srv_count | 639 | 6 | +0.0220 | srv_count is 639 connections in the observation window; normal baseline is 6 |
| count | 374 | 9 | +0.0216 | count is 374 connections in the observation window; normal baseline is 9 |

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

### IDS-00025 - Medium - probe

Reconnaissance / port scanning. Anomaly score **0.6080** (threshold 0.5386); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: flag is 'REJ' while typical traffic uses 'SF'; diff_srv_rate is 0.62 compared with a normal baseline of 0.079; dst_host_diff_srv_rate is 0.91 compared with a normal baseline of 0.088; same_srv_rate is 0.15 compared with a normal baseline of 0.809; dst_host_same_srv_rate is 0.13 compared with a normal baseline of 0.792.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | REJ | SF | +0.0660 | flag is 'REJ' while typical traffic uses 'SF' |
| diff_srv_rate | 0.623 | 0.079 | +0.0324 | diff_srv_rate is 0.62 compared with a normal baseline of 0.079 |
| dst_host_diff_srv_rate | 0.910 | 0.088 | +0.0243 | dst_host_diff_srv_rate is 0.91 compared with a normal baseline of 0.088 |
| same_srv_rate | 0.154 | 0.809 | +0.0209 | same_srv_rate is 0.15 compared with a normal baseline of 0.809 |
| dst_host_same_srv_rate | 0.135 | 0.792 | +0.0188 | dst_host_same_srv_rate is 0.13 compared with a normal baseline of 0.792 |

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

### IDS-00030 - High - c2_beacon

Command-and-control beaconing. Anomaly score **0.4434** (threshold 0.5386); classifier confidence 100%; fired by **classifier**.

**Explanation:** Primary drivers: session duration is 60.9s versus a normal baseline of 1.4s; count is 3 connections in the observation window; normal baseline is 9; same_srv_rate is 0.97 compared with a normal baseline of 0.809; dst_host_same_srv_rate is 0.95 compared with a normal baseline of 0.792; srv_count is 2 connections in the observation window; normal baseline is 6.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| duration | 60.92 | 1.39 | +0.0261 | session duration is 60.9s versus a normal baseline of 1.4s |
| count | 3 | 9 | +0.0133 | count is 3 connections in the observation window; normal baseline is 9 |
| same_srv_rate | 0.967 | 0.809 | +0.0071 | same_srv_rate is 0.97 compared with a normal baseline of 0.809 |
| dst_host_same_srv_rate | 0.953 | 0.792 | +0.0053 | dst_host_same_srv_rate is 0.95 compared with a normal baseline of 0.792 |
| srv_count | 2 | 6 | +0.0045 | srv_count is 2 connections in the observation window; normal baseline is 6 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1071 | Application Layer Protocol |
| NIST CSF 2.0 | DE.CM-01 | Networks and network activity are monitored |
| NIST CSF 2.0 | DE.AE-02 | Analysis is performed to understand event activity |
| ISO/IEC 27001:2022 | A.8.16 | Monitoring activities |
| ISO/IEC 27001:2022 | A.8.7 | Protection against malware |
| PCI DSS v4.0 | Req 10.6 | Monitor all system and network activity |
| GDPR | Art. 32(1)(a) | Pseudonymisation and encryption |
| PECA 2016 (Pakistan) | s.23 | Malicious code |

**Recommended response**

- Identify the beaconing host and inspect outbound destinations.
- Block the destination at the proxy or firewall and capture a memory image.
- Hunt for additional hosts exhibiting the same periodic pattern.

### IDS-00035 - Medium - probe

Reconnaissance / port scanning. Anomaly score **0.5781** (threshold 0.5386); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: flag is 'REJ' while typical traffic uses 'SF'; dst_host_diff_srv_rate is 0.86 compared with a normal baseline of 0.088; diff_srv_rate is 0.98 compared with a normal baseline of 0.079; same_srv_rate is 0.05 compared with a normal baseline of 0.809; dst_host_same_srv_rate is 0.12 compared with a normal baseline of 0.792.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | REJ | SF | +0.0711 | flag is 'REJ' while typical traffic uses 'SF' |
| dst_host_diff_srv_rate | 0.857 | 0.088 | +0.0295 | dst_host_diff_srv_rate is 0.86 compared with a normal baseline of 0.088 |
| diff_srv_rate | 0.978 | 0.079 | +0.0249 | diff_srv_rate is 0.98 compared with a normal baseline of 0.079 |
| same_srv_rate | 0.049 | 0.809 | +0.0207 | same_srv_rate is 0.05 compared with a normal baseline of 0.809 |
| dst_host_same_srv_rate | 0.119 | 0.792 | +0.0137 | dst_host_same_srv_rate is 0.12 compared with a normal baseline of 0.792 |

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

### IDS-00037 - High - r2l

Remote-to-local brute force / unauthorised access. Anomaly score **0.5310** (threshold 0.5386); classifier confidence 100%; fired by **classifier**.

**Explanation:** Primary drivers: 16 failed logins observed; normal baseline is 0; rerror_rate is 0.78 compared with a normal baseline of 0.014; session duration is 22.9s versus a normal baseline of 1.4s; service is 'ftp' while typical traffic uses 'http'; dst_bytes is 58 bytes (0.0x the normal baseline of 1,714 bytes).

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| failed_logins | 16 | 0 | +0.0421 | 16 failed logins observed; normal baseline is 0 |
| rerror_rate | 0.784 | 0.014 | +0.0404 | rerror_rate is 0.78 compared with a normal baseline of 0.014 |
| duration | 22.88 | 1.39 | +0.0302 | session duration is 22.9s versus a normal baseline of 1.4s |
| service | ftp | http | +0.0156 | service is 'ftp' while typical traffic uses 'http' |
| dst_bytes | 58 | 1,714 | +0.0044 | dst_bytes is 58 bytes (0.0x the normal baseline of 1,714 bytes) |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1110 | Brute Force |
| MITRE ATT&CK | T1078 | Valid Accounts |
| NIST CSF 2.0 | PR.AA-05 | Identity proofing, authentication and authorisation |
| ISO/IEC 27001:2022 | A.8.5 | Secure authentication |
| PCI DSS v4.0 | Req 8.3 | Secure authentication for system and application access |
| HIPAA Security Rule | 164.312(a)(1) | Access control |
| GDPR | Art. 32(1)(b) | Confidentiality, integrity, availability and resilience |
| PECA 2016 (Pakistan) | s.3 | Unauthorised access to information system or data |
| PCI DSS v4.0 | Req 8.3.1 | Manage authentication credentials |

**Recommended response**

- Check authentication logs for the affected account and source address.
- Enforce MFA and lock or reset suspected compromised accounts.
- Review all successful logins from the same source in the previous 24 hours.

### IDS-00038 - High - dos

Denial-of-service / SYN flood. Anomaly score **0.6171** (threshold 0.5386); classifier confidence 100%; fired by **both**.

**Explanation:** Primary drivers: flag is 'S0' while typical traffic uses 'SF'; dst_host_serror_rate is 0.90 compared with a normal baseline of 0.017; serror_rate is 1.00 compared with a normal baseline of 0.017; srv_count is 689 connections in the observation window; normal baseline is 6; count is 622 connections in the observation window; normal baseline is 9.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| flag | S0 | SF | +0.0497 | flag is 'S0' while typical traffic uses 'SF' |
| dst_host_serror_rate | 0.899 | 0.017 | +0.0375 | dst_host_serror_rate is 0.90 compared with a normal baseline of 0.017 |
| serror_rate | 0.998 | 0.017 | +0.0223 | serror_rate is 1.00 compared with a normal baseline of 0.017 |
| srv_count | 689 | 6 | +0.0196 | srv_count is 689 connections in the observation window; normal baseline is 6 |
| count | 622 | 9 | +0.0167 | count is 622 connections in the observation window; normal baseline is 9 |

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

### IDS-00044 - Critical - u2r

User-to-root privilege escalation attempt. Anomaly score **0.5063** (threshold 0.5386); classifier confidence 97%; fired by **classifier**.

**Explanation:** Primary drivers: service is 'telnet' while typical traffic uses 'http'; protocol_type is 'udp' while typical traffic uses 'tcp'; session duration is 3.8s versus a normal baseline of 1.4s; payload entropy is 6.79 versus a normal baseline of 4.19; srv_serror_rate is 0.09 compared with a normal baseline of 0.017.

| Feature | Observed | Normal | Contribution | Why it matters |
| --- | --- | --- | ---: | --- |
| service | telnet | http | +0.0300 | service is 'telnet' while typical traffic uses 'http' |
| protocol_type | udp | tcp | +0.0285 | protocol_type is 'udp' while typical traffic uses 'tcp' |
| duration | 3.85 | 1.39 | +0.0150 | session duration is 3.8s versus a normal baseline of 1.4s |
| payload_entropy | 6.79 | 4.19 | +0.0141 | payload entropy is 6.79 versus a normal baseline of 4.19 |
| srv_serror_rate | 0.086 | 0.017 | +0.0136 | srv_serror_rate is 0.09 compared with a normal baseline of 0.017 |

**Law and compliance mapping**

| Framework | Reference | Requirement |
| --- | --- | --- |
| MITRE ATT&CK | T1068 | Exploitation for Privilege Escalation |
| NIST CSF 2.0 | PR.AA-05 | Identity proofing, authentication and authorisation |
| ISO/IEC 27001:2022 | A.8.2 | Privileged access rights |
| ISO/IEC 27001:2022 | A.8.18 | Use of privileged utility programs |
| PCI DSS v4.0 | Req 7.2 | Restrict access to system components by need to know |
| HIPAA Security Rule | 164.312(a)(2)(ii) | Automatic logoff and privilege management |
| GDPR | Art. 32(1)(b) | Confidentiality, integrity, availability and resilience |
| PECA 2016 (Pakistan) | s.5 | Interference with information system or data |
| ISO/IEC 27001:2022 | A.8.7 | Protection against malware |
| MITRE ATT&CK | T1027 | Obfuscated Files or Information |

**Recommended response**

- Isolate the affected host and collect process, registry and memory evidence.
- Review privileged account activity and recent software installations.
- Escalate immediately to a senior incident responder.

Detailed sections are limited to 10 alerts; see `alerts.json` for all 50.
