# Methodology

## Dataset

The bundled dataset is generated deterministically (seed 42) because a public repository should not depend on a large external download. It follows NSL-KDD / UNSW-NB15 feature conventions so the same pipeline can be applied to a real CSV with the same columns.

Default composition: 4,000 benign flows and 250 flows for each of six attack classes (5,500 rows total).

| Class | Behaviour modelled |
| --- | --- |
| normal | Typical enterprise web, DNS, SSH and email traffic |
| dos | High connection counts, short sessions, elevated SYN error rate |
| probe | Many destination ports, high different-service rate, rejected flags |
| r2l | Repeated failed logins against SSH/FTP/Telnet |
| u2r | Short high-entropy sessions against administrative services |
| c2_beacon | Regular small outbound HTTP/S sessions at near-fixed intervals |
| exfiltration | Very large outbound transfers with little inbound traffic |

See `data/README.md` for the feature dictionary.

## Preprocessing

- Numeric features: `StandardScaler`.
- Categorical features (`protocol_type`, `service`, `flag`): `OneHotEncoder(handle_unknown="ignore")`.
- Transformer is fitted once during training and persisted with the model.

## Model training

1. Fit preprocessing on all training rows so rare categorical levels are represented.
2. Fit `IsolationForest(n_estimators=200, contamination="auto")` on benign flows only.
3. Convert raw scores with `anomaly_score = -score_samples(X)` so higher is more anomalous.
4. Set `threshold = quantile(benign_scores, 0.99)`.
5. Fit `RandomForestClassifier(n_estimators=150, class_weight="balanced_subsample")` on all labelled flows.

The supervised classifier does not set the threshold. It only supplies a category after unsupervised or hybrid detection has fired.

## Evaluation protocol

- Stratified 70/30 train/test split on `attack_type`, seed 42.
- The model is fitted on the training split only.
- Binary ground truth is `label == "anomaly"`.
- Reported metrics: precision, recall, F1, accuracy and confusion matrix.
- Category accuracy is measured only on flagged test flows with a known attack class.

## Measured results

| Metric | Value |
| --- | ---: |
| Precision | 0.9675 |
| Recall | 0.9926 |
| F1 | 0.9799 |
| Accuracy | 0.9874 |
| Category accuracy on flagged flows | 1.0000 |
| Confusion matrix `[[TN, FP], [FN, TP]]` | `[[591, 9], [2, 268]]` |

Nine benign flows were flagged (1.5% false-positive rate on this split) and two attack flows were missed.

Reproduce with:

```powershell
python -m ai_ids evaluate --input data/sample_traffic.csv --output outputs/evaluation.json
```

## Explainability

Attribution is calculated by resetting one feature at a time to a benign baseline and measuring the change in anomaly score. This is an occlusion sensitivity method:

```text
contribution_f = score(record) - score(record with feature f set to benign baseline)
```

Positive contributions push toward the alert. Values are converted to analyst-readable sentences that compare the observation with the benign baseline. Only the top five positive contributors are shown by default.

## Alert severity

| Severity | Rule |
| --- | --- |
| Critical | U2R or exfiltration category, or anomaly score >= 1.6x threshold |
| High | DoS, R2L or C2 beacon category, or anomaly score >= 1.3x threshold |
| Medium | Probe or unclassified anomaly |
| Low | Not flagged |

## Threats to validity

- Synthetic data is cleaner than production telemetry; real false-positive rates will differ.
- Periodic beaconing and privilege escalation are deliberately separable in the synthetic feature space; real traffic is noisier.
- Occlusion sensitivity assumes feature independence and can understate interactions between correlated features.
- No temporal aggregation is used; a flow-level view cannot detect slow, low-volume campaigns without enrichment.

## Recommended next steps for production use

1. Replace synthetic data with labelled NetFlow/Zeek records from the target environment.
2. Recalibrate the threshold per network segment and re-evaluate weekly.
3. Add temporal features (rolling counts, inter-arrival variance, destination ASN reputation).
4. Route JSON alerts to Wazuh, Splunk or ELK and track analyst dispositions.
5. Review `config/law_rules.json` with legal and compliance stakeholders before operational use.

## Real public dataset evaluation (v1.1)

The project now also trains and evaluates on NSL-KDD. Provenance, feature
mapping and sampling are documented in [DATASET_REAL.md](DATASET_REAL.md).

| Item | Value |
| --- | --- |
| Raw sources | NSL-KDD `KDDTrain+.csv` and `KDDTest+.csv` |
| Prepared train rows | 20,000 |
| Prepared test rows | 8,000 |
| Model bundle | `models/real/ids_model.joblib` |
| Reports | `outputs/real_alerts.json`, `.md`, `_ids_report.html` |
| Metrics | `outputs/real_evaluation.json` |
| Graphs | `docs/graphs/real_*.png` |

Reproduce with:

```powershell
python scripts/prepare_real_dataset.py
python scripts/train_real.py
```

Measured held-out metrics:

| Metric | Value |
| --- | ---: |
| Precision | 0.9816 |
| Recall | 0.4172 |
| F1 | 0.5855 |
| Accuracy | 0.5275 |
| Category accuracy on flagged attacks | 0.8710 |
| False positives | 50 / 1,600 normal flows |

Per-family recall was `dos` 0.7300, `probe` 0.8669, `r2l` 0.0456 and `u2r`
0.0262. These are honest results on a family-balanced sample of the legacy
KDDTest+ capture. The low `r2l`/`u2r` recall is driven by rare families and by
attack types present in the test capture but absent from the train capture. The
balanced sample also over-represents rare families, so aggregate accuracy is
not an operational prevalence estimate. No tuning was performed on the test
set.

## Live local traffic methodology

The local sniffer parses each packet with Scapy and aggregates it into a
bidirectional flow key of source IP, destination IP, source port, destination
port and protocol. It records:

- byte counts, packet count and duration;
- TCP flags and a deterministic port-to-service mapping;
- Shannon entropy of the first 512 payload bytes;
- destination-port diversity observed within the flow;
- block-rule matches and the action applied inside the capture.

The resulting `data/live_traffic.csv` uses the same 21 model features plus
Wireshark-style metadata (`timestamp`, endpoints, ports, protocol, service,
flag, packet count, blocked state, matched rules and info). Live flows have no
ground-truth labels, so detection is scored with the saved model and the
dashboard displays reference-model metrics with an explicit note. Benign local
traffic usually falls below the calibrated threshold, so live analysis also
flags a small bounded relative queue (2% of flows, capped at 10 by default) and
labels it `relative_live`. This is an analyst review queue, not a calibrated
detection claim. Stopping a capture automatically rescores the live CSV and
refreshes alerts. **Start sniffing** may be clicked from Sample, Real or Live
local; the dashboard switches to Live local before showing capture results.
Bounded runs use the configured Seconds or Max packets value so the final
analysis always happens without waiting for manual Stop.

Live-mode limitations:

- Windows raw capture requires Npcap and usually administrator rights; the UI
  reports a clear error instead of crashing if the driver is unavailable.
- BPF filters can restrict what is captured (for example `tcp port 443`).
- Encrypted payload entropy describes byte distribution only; it does not
  decrypt or inspect application content.
- Rule matching blocks matched packets from the live analysis view. It does not
  change OS firewall state; generated commands must be reviewed and applied by
  an administrator/root user.
