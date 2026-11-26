# Dataset

`sample_traffic.csv` is generated deterministically by `python -m ai_ids generate-data` with seed 42. It is provided so the repository can be cloned and demonstrated without external data downloads.

## Feature dictionary

### Numeric features

| Feature | Description | Normal baseline |
| --- | --- | --- |
| `duration` | Session duration in seconds | ~1.6 s |
| `src_bytes` | Bytes sent by the source | ~1,100 |
| `dst_bytes` | Bytes sent by the destination | ~1,800 |
| `count` | Connections to the same host in the observation window | ~8 |
| `srv_count` | Connections to the same service in the window | ~5 |
| `serror_rate` | Fraction of connections with SYN errors | < 0.05 |
| `srv_serror_rate` | SYN-error fraction for the same service | < 0.05 |
| `rerror_rate` | Fraction of connections with REJ errors | < 0.05 |
| `same_srv_rate` | Fraction of connections to the same service | ~0.8 |
| `diff_srv_rate` | Fraction of connections to different services | ~0.1 |
| `dst_host_count` | Connections to the destination host | ~60 |
| `dst_host_srv_count` | Connections to services on that host | ~45 |
| `dst_host_same_srv_rate` | Same-service rate for that host | ~0.8 |
| `dst_host_diff_srv_rate` | Different-service rate for that host | ~0.1 |
| `dst_host_serror_rate` | SYN-error rate for that host | < 0.05 |
| `failed_logins` | Failed authentication attempts in the session | 0 |
| `unique_dst_ports` | Distinct destination ports contacted | 1–4 |
| `payload_entropy` | Shannon entropy of the payload sample (0–8) | ~4.2 |

### Categorical features

| Feature | Values |
| --- | --- |
| `protocol_type` | `tcp`, `udp`, `icmp` |
| `service` | `http`, `https`, `dns`, `ssh`, `ftp`, `smtp`, `telnet`, `other` |
| `flag` | `SF`, `S0`, `REJ`, `S1` |

### Labels

| Column | Values |
| --- | --- |
| `label` | `normal`, `anomaly` |
| `attack_type` | `normal`, `dos`, `probe`, `r2l`, `u2r`, `c2_beacon`, `exfiltration` |

## Using real data

Replace the CSV passed to `--input` with your own export containing all 21 feature columns. `label` and `attack_type` are required for `train` and `evaluate`; they are optional for `detect` (if `label` is absent, the whole input is used as the explanation baseline).

Unseen categorical values are handled by `OneHotEncoder(handle_unknown="ignore")`. Numeric columns must be present and parseable as numbers.

## Additional source files (v1.1)

| File | Purpose |
| --- | --- |
| `raw/nsl_kdd/KDDTrain+.csv`, `KDDTest+.csv` | Unmodified public NSL-KDD source files |
| `raw/nsl_kdd/prepared_train.csv`, `prepared_test.csv` | Mapped 21-feature subsets used for real training/evaluation |
| `real_traffic.csv` | 28,000-row combination of the prepared real subsets |
| `live_traffic.csv` | Created by a local capture; contains live flows when sniffing has run |

`real_traffic.csv` keeps the exact model schema: 21 feature columns plus
`label` and `attack_type`. See [docs/DATASET_REAL.md](../docs/DATASET_REAL.md)
for provenance and estimated features.

`live_traffic.csv` adds Wireshark-style metadata for analysis:

| Column | Meaning |
| --- | --- |
| `timestamp` | UTC time of the first packet in the flow |
| `src_ip`, `dst_ip`, `src_port`, `dst_port` | Observed endpoints |
| `protocol` | Captured protocol label (`tcp`, `udp`, `icmp`, `arp`) |
| `packet_count`, `blocked`, `matched_rules`, `info` | Aggregation and rule context |

`service` and `flag` remain the categorical model features rather than being
duplicated as extra columns.
