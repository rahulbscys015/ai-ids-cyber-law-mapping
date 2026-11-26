"""Deterministic synthetic network-flow dataset generation and loading.

The generated dataset follows the feature conventions of public network
intrusion datasets (NSL-KDD / UNSW-NB15) so the same preprocessing pipeline
can be applied to real captures by replacing the CSV passed to ``--input``.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd

NUMERIC_FEATURES = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_serror_rate",
    "failed_logins",
    "unique_dst_ports",
    "payload_entropy",
]

CATEGORICAL_FEATURES = ["protocol_type", "service", "flag"]

FEATURE_COLUMNS = NUMERIC_FEATURES + CATEGORICAL_FEATURES

LABEL_COLUMN = "label"
ATTACK_COLUMN = "attack_type"

ATTACK_TYPES = [
    "normal",
    "dos",
    "probe",
    "r2l",
    "u2r",
    "c2_beacon",
    "exfiltration",
]

ATTACK_DESCRIPTIONS = {
    "normal": "Benign traffic",
    "dos": "Denial-of-service / SYN flood",
    "probe": "Reconnaissance / port scanning",
    "r2l": "Remote-to-local brute force / unauthorised access",
    "u2r": "User-to-root privilege escalation attempt",
    "c2_beacon": "Command-and-control beaconing",
    "exfiltration": "Data exfiltration",
}

_SERVICES = ["http", "https", "dns", "ssh", "ftp", "smtp", "telnet", "other"]


def _clipped(values: np.ndarray, low: float, high: float) -> np.ndarray:
    return np.clip(values, low, high)


def _base_flows(rng: np.random.Generator, n: int) -> dict[str, np.ndarray]:
    """Create a benign traffic baseline that attack profiles then modify."""
    return {
        "duration": _clipped(rng.gamma(2.0, 0.8, n), 0.0, 120.0),
        "src_bytes": _clipped(rng.lognormal(7.0, 0.9, n), 1.0, 1e7),
        "dst_bytes": _clipped(rng.lognormal(7.5, 0.9, n), 1.0, 1e7),
        "count": _clipped(rng.poisson(8, n) + 1, 1, 1000),
        "srv_count": _clipped(rng.poisson(5, n) + 1, 1, 1000),
        "serror_rate": _clipped(rng.beta(1.0, 40.0, n), 0.0, 1.0),
        "srv_serror_rate": _clipped(rng.beta(1.0, 40.0, n), 0.0, 1.0),
        "rerror_rate": _clipped(rng.beta(1.0, 50.0, n), 0.0, 1.0),
        "same_srv_rate": _clipped(rng.beta(20.0, 5.0, n), 0.0, 1.0),
        "diff_srv_rate": _clipped(rng.beta(2.0, 20.0, n), 0.0, 1.0),
        "dst_host_count": _clipped(rng.integers(10, 120, n), 1, 1000),
        "dst_host_srv_count": _clipped(rng.integers(5, 90, n), 1, 1000),
        "dst_host_same_srv_rate": _clipped(rng.beta(18.0, 5.0, n), 0.0, 1.0),
        "dst_host_diff_srv_rate": _clipped(rng.beta(2.0, 18.0, n), 0.0, 1.0),
        "dst_host_serror_rate": _clipped(rng.beta(1.0, 40.0, n), 0.0, 1.0),
        "failed_logins": _clipped(rng.poisson(0.1, n), 0, 50),
        "unique_dst_ports": _clipped(rng.integers(1, 5, n), 1, 1000),
        "payload_entropy": _clipped(rng.normal(4.2, 0.4, n), 0.0, 8.0),
        "protocol_type": rng.choice(
            ["tcp", "udp", "icmp"], n, p=[0.75, 0.20, 0.05]
        ),
        "service": rng.choice(
            _SERVICES, n, p=[0.38, 0.30, 0.12, 0.06, 0.04, 0.03, 0.02, 0.05]
        ),
        "flag": rng.choice(["SF", "S0", "REJ", "S1"], n, p=[0.90, 0.04, 0.03, 0.03]),
    }


def _attack_flows(
    rng: np.random.Generator, attack: str, n: int
) -> dict[str, np.ndarray]:
    data = _base_flows(rng, n)

    if attack == "dos":
        data["duration"] = _clipped(rng.exponential(0.2, n), 0.0, 2.0)
        data["src_bytes"] = rng.integers(40, 200, n).astype(float)
        data["dst_bytes"] = rng.integers(0, 80, n).astype(float)
        data["count"] = rng.integers(200, 900, n).astype(float)
        data["srv_count"] = rng.integers(150, 700, n).astype(float)
        data["serror_rate"] = rng.uniform(0.80, 1.0, n)
        data["srv_serror_rate"] = rng.uniform(0.80, 1.0, n)
        data["dst_host_count"] = rng.integers(200, 600, n).astype(float)
        data["dst_host_serror_rate"] = rng.uniform(0.75, 1.0, n)
        data["flag"] = np.full(n, "S0")
        data["service"] = rng.choice(["http", "https", "dns"], n)

    elif attack == "probe":
        data["duration"] = _clipped(rng.exponential(0.1, n), 0.0, 1.0)
        data["unique_dst_ports"] = rng.integers(60, 500, n).astype(float)
        data["diff_srv_rate"] = rng.uniform(0.6, 1.0, n)
        data["same_srv_rate"] = rng.uniform(0.0, 0.2, n)
        data["dst_host_diff_srv_rate"] = rng.uniform(0.6, 1.0, n)
        data["dst_host_same_srv_rate"] = rng.uniform(0.0, 0.25, n)
        data["count"] = rng.integers(20, 120, n).astype(float)
        data["protocol_type"] = rng.choice(["tcp", "udp"], n, p=[0.8, 0.2])
        data["flag"] = rng.choice(["REJ", "S0"], n, p=[0.6, 0.4])

    elif attack == "r2l":
        data["failed_logins"] = rng.integers(4, 25, n).astype(float)
        data["service"] = rng.choice(["ssh", "ftp", "telnet"], n)
        data["duration"] = rng.uniform(1.0, 25.0, n)
        data["src_bytes"] = _clipped(rng.lognormal(6.0, 1.0, n), 1.0, 1e7)
        data["dst_bytes"] = _clipped(rng.lognormal(6.0, 1.0, n), 1.0, 1e7)
        data["flag"] = rng.choice(["SF", "S0"], n, p=[0.5, 0.5])
        data["rerror_rate"] = rng.uniform(0.2, 0.9, n)

    elif attack == "u2r":
        data["duration"] = rng.uniform(0.2, 5.0, n)
        data["service"] = rng.choice(["telnet", "ftp", "ssh"], n)
        data["payload_entropy"] = rng.uniform(6.2, 8.0, n)
        data["src_bytes"] = rng.integers(20, 400, n).astype(float)
        data["count"] = rng.integers(1, 12, n).astype(float)
        data["srv_count"] = rng.integers(1, 8, n).astype(float)
        data["flag"] = np.full(n, "SF")

    elif attack == "c2_beacon":
        data["duration"] = _clipped(rng.normal(60.0, 1.0, n), 1.0, 120.0)
        data["src_bytes"] = _clipped(rng.normal(320.0, 8.0, n), 1.0, 1e7)
        data["dst_bytes"] = _clipped(rng.normal(120.0, 6.0, n), 1.0, 1e7)
        data["same_srv_rate"] = rng.uniform(0.9, 1.0, n)
        data["dst_host_same_srv_rate"] = rng.uniform(0.9, 1.0, n)
        data["count"] = rng.integers(1, 6, n).astype(float)
        data["srv_count"] = rng.integers(1, 5, n).astype(float)
        data["service"] = rng.choice(["http", "https"], n)
        data["protocol_type"] = np.full(n, "tcp")
        data["flag"] = np.full(n, "SF")

    elif attack == "exfiltration":
        data["dst_bytes"] = _clipped(rng.lognormal(15.0, 0.5, n), 1.0, 1e9)
        data["src_bytes"] = rng.integers(100, 800, n).astype(float)
        data["duration"] = rng.uniform(10.0, 90.0, n)
        data["service"] = rng.choice(["https", "ftp", "dns"], n, p=[0.6, 0.3, 0.1])
        data["payload_entropy"] = rng.uniform(6.0, 8.0, n)
        data["flag"] = np.full(n, "SF")

    else:
        raise ValueError(f"Unknown attack type: {attack}")

    return data


def _frame_from_dict(data: dict[str, np.ndarray], attack: str) -> pd.DataFrame:
    frame = pd.DataFrame(data)
    frame[LABEL_COLUMN] = "normal" if attack == "normal" else "anomaly"
    frame[ATTACK_COLUMN] = attack
    return frame


def generate_dataset(
    n_normal: int = 4000,
    n_per_attack: int = 250,
    seed: int = 42,
) -> pd.DataFrame:
    """Generate a deterministic labelled network-flow dataset."""
    if n_normal < 10 or n_per_attack < 1:
        raise ValueError("n_normal must be >= 10 and n_per_attack must be >= 1")

    rng = np.random.default_rng(seed)
    frames = [_frame_from_dict(_base_flows(rng, n_normal), "normal")]
    for attack in ATTACK_TYPES[1:]:
        frames.append(_frame_from_dict(_attack_flows(rng, attack, n_per_attack), attack))

    dataset = pd.concat(frames, ignore_index=True)
    dataset = dataset[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN]]
    return dataset.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def save_dataset(dataset: pd.DataFrame, path: Path | str) -> Path:
    """Write *dataset* to CSV, creating the parent directory if needed."""
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(destination, index=False)
    return destination


def load_dataset(path: Path | str) -> pd.DataFrame:
    """Load and validate a CSV dataset."""
    dataset = pd.read_csv(Path(path))
    missing = [column for column in FEATURE_COLUMNS if column not in dataset.columns]
    if missing:
        raise ValueError(f"Dataset is missing required columns: {', '.join(missing)}")
    return dataset
