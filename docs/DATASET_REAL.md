# Real public dataset: NSL-KDD

## Source attribution

| File | Source URL | SHA-256 |
| --- | --- | --- |
| `KDDTrain+.csv` | https://raw.githubusercontent.com/kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM/main/KDDTrain%2B.csv | `44e12a6362806809fd33a7cfc486696379f5719c569dc929485a1fa68eae10e2` |
| `KDDTest+.csv` | https://raw.githubusercontent.com/kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM/main/KDDTest%2B.csv | `fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84` |

The files are the public `KDDTrain+.csv` (`125,973` rows)
and `KDDTest+.csv` (`22,544` rows) captures hosted in
[kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM](https://github.com/kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM).
They are headerless, use the canonical 41-field NSL-KDD order plus a difficulty
score, and are stored unmodified under `data/raw/nsl_kdd/`.

## Prepared files

* `data/raw/nsl_kdd/prepared_train.csv` - 20,000 rows.
* `data/raw/nsl_kdd/prepared_test.csv` - 8,000 rows.
* `data/real_traffic.csv` - 28,000 rows, the
  concatenation of both subsets. Each row has exactly `FEATURE_COLUMNS` plus
  `label` and `attack_type` from `src/ai_ids/data.py`.
* `outputs/real_dataset_manifest.json` - machine-readable provenance and
  per-family sampling details.

Both subsets are family-stratified and balanced across `normal`, `dos`, `probe`,
`r2l` and `u2r` (equal quotas per family, shuffled with a fixed seed). Rare
families are sampled with replacement; the manifest records where this
happened. Training and test subsets come from the separate NSL-KDD train/test
captures, so they are not a random split of the same file.

## Feature mapping

* Direct numeric mappings: `duration`, `src_bytes`, `dst_bytes`, `count`,
  `srv_count`, `serror_rate`, `srv_serror_rate`, `rerror_rate`,
  `same_srv_rate`, `diff_srv_rate`, `dst_host_count`, `dst_host_srv_count`,
  `dst_host_same_srv_rate`, `dst_host_diff_srv_rate`,
  `dst_host_serror_rate`.
* `failed_logins` = NSL-KDD `num_failed_logins`.
* `protocol_type`, `service` and `flag` are copied verbatim.
* `unique_dst_ports` = `round(1 + dst_host_srv_diff_host_rate * srv_count)`,
  clipped to 1..1000. NSL-KDD has no destination-port field; this uses the
  same-service different-host rate as a deterministic proxy for endpoint
  diversity, so it is an estimate rather than a port count.
* `payload_entropy` = `clip(4 + service_offset + 1.4 * (source_byte_share - 0.5), 0, 8)`,
  where `service_offset` is a stable SHA-256-derived value in [0, 1) for the
  service name and `source_byte_share = log1p(src_bytes) / (log1p(src_bytes) +
  log1p(dst_bytes))`. NSL-KDD contains no payload bytes, so this is a
  deterministic byte/service-based proxy, **not** a measured Shannon entropy.

## Label mapping

`normal` stays normal; every NSL-KDD attack name is mapped to one of `dos`,
`probe`, `r2l` or `u2r` (see `ATTACK_FAMILIES` in
`scripts/prepare_real_dataset.py`). `c2_beacon` and `exfiltration` from the
project schema are not present in NSL-KDD and therefore do not occur in this
real dataset. `label` is `normal` or `anomaly`; `attack_type` holds the family
used by the classifier and the reporting pipeline.

## Limitations

* The two estimated features above are proxies, so reported scores reflect
  this mapping as well as the underlying NSL-KDD traffic.
* The family-balanced sample over-represents rare attack families (notably
  `u2r`) relative to real network traffic; overall accuracy/precision are not
  prevalence-weighted operational estimates. Per-family recall is reported
  alongside aggregate metrics for this reason.
* Duplicate rows can occur inside a family when its source count is below the
  quota. See the manifest for exact counts.
* NSL-KDD is a legacy 1999 capture; it does not represent modern encrypted or
  enterprise traffic, and its labels are intrusion names rather than a legal
  determination. Law/framework mappings produced downstream are indicative
  and not legal advice.

## Real model run

`python scripts/train_real.py` fits `IDSModel` with the settings from
`config/detection.json` (no test-set hyperparameter tuning), saves
`models/real/ids_model.joblib`, writes `outputs/real_alerts.json`,
`outputs/real_alerts.md`, `outputs/real_ids_report.html` and
`outputs/real_evaluation.json`, and renders `docs/graphs/real_*.png`.

Held-out metrics on the 8,000-row real test subset: precision 0.9816, recall
0.4172, F1 0.5855, accuracy 0.5275, and attack-family accuracy on correctly
flagged attacks 0.8710. Per-family recall was 0.7300 (`dos`), 0.8669 (`probe`),
0.0456 (`r2l`) and 0.0262 (`u2r`); 50/1,600 normal flows were false positives.

The low `r2l`/`u2r` recall is a genuine limitation: KDDTest+ contains attack
names (for example `snmpguess`, `xterm`, `sqlattack`) absent from KDDTrain+,
and these intrusions are often indistinguishable from benign flows using the
21 available aggregate features. The balanced sampling also inflates the
apparent share of these rare families relative to live traffic. These figures
are not comparable to the synthetic demo metrics in `outputs/evaluation.json`.
