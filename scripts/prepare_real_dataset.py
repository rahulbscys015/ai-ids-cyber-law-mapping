"""Map public NSL-KDD captures into the project's 21-feature flow schema.

The downloaded KDDTrain+/KDDTest+ files are headerless, so the canonical
NSL-KDD column names are declared here. The script produces a family-balanced,
stratified subset for fast training/evaluation and records provenance and the
two unavoidable feature approximations in a manifest and in
``docs/DATASET_REAL.md``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_ids.data import (  # noqa: E402
    ATTACK_COLUMN,
    FEATURE_COLUMNS,
    LABEL_COLUMN,
    save_dataset,
)

RAW_DIR = ROOT / "data" / "raw" / "nsl_kdd"
TRAIN_RAW = RAW_DIR / "KDDTrain+.csv"
TEST_RAW = RAW_DIR / "KDDTest+.csv"
TRAIN_PREPARED = RAW_DIR / "prepared_train.csv"
TEST_PREPARED = RAW_DIR / "prepared_test.csv"
COMBINED = ROOT / "data" / "real_traffic.csv"
MANIFEST = ROOT / "outputs" / "real_dataset_manifest.json"
DOC = ROOT / "docs" / "DATASET_REAL.md"

SOURCE_BASE = (
    "https://raw.githubusercontent.com/kkmk11/"
    "NETWORK-INTRUSION-DETECTION-SYSTEM/main/"
)
SOURCE_URLS = {
    TRAIN_RAW.name: SOURCE_BASE + "KDDTrain%2B.csv",
    TEST_RAW.name: SOURCE_BASE + "KDDTest%2B.csv",
}

# Canonical NSL-KDD field order; the published CSVs contain no header row.
NSL_KDD_COLUMNS = [
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
    "label",
    "difficulty",
]

# NSL-KDD attack names grouped into the categories used by this project.
ATTACK_FAMILIES = {
    "dos": {
        "back", "apache2", "land", "mailbomb", "neptune", "pod",
        "processtable", "smurf", "teardrop", "udpstorm", "worm",
    },
    "probe": {
        "ipsweep", "mscan", "nmap", "portsweep", "saint", "satan",
    },
    "r2l": {
        "ftp_write", "guess_passwd", "httptunnel", "imap", "multihop",
        "named", "phf", "sendmail", "snmpgetattack", "snmpguess", "spy",
        "warezclient", "warezmaster", "xlock", "xsnoop",
    },
    "u2r": {
        "buffer_overflow", "loadmodule", "perl", "ps", "rootkit",
        "sqlattack", "xterm",
    },
}
LABEL_TO_FAMILY = {
    "normal": "normal",
    **{attack: family for family, attacks in ATTACK_FAMILIES.items() for attack in attacks},
}
FAMILIES = ["normal", "dos", "probe", "r2l", "u2r"]

DIRECT_NUMERIC = [
    "duration", "src_bytes", "dst_bytes", "count", "srv_count",
    "serror_rate", "srv_serror_rate", "rerror_rate", "same_srv_rate",
    "diff_srv_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_serror_rate",
]


def _numeric(frame: pd.DataFrame, column: str) -> np.ndarray:
    return pd.to_numeric(frame[column], errors="coerce").fillna(0.0).to_numpy(dtype=float)


def _payload_entropy_proxy(source: pd.DataFrame) -> np.ndarray:
    """Deterministic byte/service proxy for payload entropy (0..8 bits).

    NSL-KDD does not contain packet payloads, so a true Shannon entropy cannot
    be computed. A stable per-service baseline (SHA-256 of the service name)
    is combined with the share of traffic volume sent by the source. The value
    is reproducible and suitable as a model feature, but it is an estimate,
    not a measurement.
    """
    services = source["service"].astype(str)
    offsets = services.map(
        lambda value: int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16) % 100
        / 100.0
    ).to_numpy(dtype=float)
    baseline = 4.0 + offsets
    src = np.log1p(np.clip(_numeric(source, "src_bytes"), 0.0, None))
    dst = np.log1p(np.clip(_numeric(source, "dst_bytes"), 0.0, None))
    source_share = src / (src + dst + 1e-9)
    return np.clip(baseline + 1.4 * (source_share - 0.5), 0.0, 8.0)


def _unique_dst_ports_proxy(source: pd.DataFrame) -> np.ndarray:
    """Estimate destination-port diversity from same-service host diversity.

    NSL-KDD has no destination-port field. ``dst_host_srv_diff_host_rate`` is
    the fraction of same-service connections aimed at different hosts; using
    it as a multiplier on ``srv_count`` gives a monotone proxy for the number
    of distinct endpoints/ports touched. Values are clipped to 1..1000.
    """
    rate = np.clip(_numeric(source, "dst_host_srv_diff_host_rate"), 0.0, 1.0)
    connections = np.clip(_numeric(source, "srv_count"), 1.0, 1000.0)
    return np.clip(np.round(1.0 + rate * connections), 1.0, 1000.0)


def map_raw_frame(source: pd.DataFrame, source_name: str) -> pd.DataFrame:
    """Convert a raw NSL-KDD frame to project features, label and family."""
    missing = [column for column in NSL_KDD_COLUMNS if column not in source.columns]
    if missing:
        raise ValueError(f"{source_name} is missing NSL-KDD columns: {', '.join(missing)}")

    mapped = pd.DataFrame(index=source.index)
    for column in DIRECT_NUMERIC:
        mapped[column] = _numeric(source, column)
    mapped["failed_logins"] = np.clip(
        _numeric(source, "num_failed_logins"), 0.0, 50.0
    )
    mapped["unique_dst_ports"] = _unique_dst_ports_proxy(source)
    mapped["payload_entropy"] = _payload_entropy_proxy(source)
    for column in ("protocol_type", "service", "flag"):
        mapped[column] = source[column].astype(str).str.strip()

    raw_labels = source["label"].astype(str).str.strip().str.lower()
    unknown = sorted(set(raw_labels.unique()) - set(LABEL_TO_FAMILY))
    if unknown:
        raise ValueError(f"Unmapped NSL-KDD attack names in {source_name}: {unknown}")
    families = raw_labels.map(LABEL_TO_FAMILY)
    mapped[LABEL_COLUMN] = np.where(families == "normal", "normal", "anomaly")
    mapped[ATTACK_COLUMN] = families
    return mapped[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN]]


def balanced_sample(
    frame: pd.DataFrame, size: int, seed: int
) -> tuple[pd.DataFrame, dict[str, object]]:
    """Stratify by attack family with equal quotas (deterministic)."""
    if size < len(FAMILIES):
        raise ValueError(f"--size must be at least {len(FAMILIES)}")
    groups = {name: frame[frame[ATTACK_COLUMN] == name] for name in FAMILIES}
    empty = [name for name, group in groups.items() if group.empty]
    if empty:
        raise ValueError(f"Missing attack families in source data: {empty}")

    base, extra = divmod(size, len(FAMILIES))
    chosen, details = [], {}
    for position, name in enumerate(FAMILIES):
        quota = base + (1 if position < extra else 0)
        group = groups[name]
        replace = quota > len(group)
        sample = group.sample(n=quota, replace=replace, random_state=seed + position)
        chosen.append(sample)
        details[name] = {
            "rows": int(quota),
            "available_source_rows": int(len(group)),
            "sampled_with_replacement": bool(replace),
        }
    combined = (
        pd.concat(chosen, ignore_index=True)
        .sample(frac=1.0, random_state=seed)
        .reset_index(drop=True)
    )
    return combined, details


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_documentation(manifest: dict[str, object]) -> None:
    doc = """# Real public dataset: NSL-KDD

## Source attribution

| File | Source URL | SHA-256 |
| --- | --- | --- |
"""
    for name, entry in manifest["sources"].items():
        doc += f"| `{name}` | {entry['url']} | `{entry['sha256']}` |\n"
    doc += f"""
The files are the public `KDDTrain+.csv` (`{manifest['source_rows']['train']:,}` rows)
and `KDDTest+.csv` (`{manifest['source_rows']['test']:,}` rows) captures hosted in
[kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM](https://github.com/kkmk11/NETWORK-INTRUSION-DETECTION-SYSTEM).
They are headerless, use the canonical 41-field NSL-KDD order plus a difficulty
score, and are stored unmodified under `data/raw/nsl_kdd/`.

## Prepared files

* `data/raw/nsl_kdd/prepared_train.csv` - {manifest['prepared_rows']['train']:,} rows.
* `data/raw/nsl_kdd/prepared_test.csv` - {manifest['prepared_rows']['test']:,} rows.
* `data/real_traffic.csv` - {manifest['prepared_rows']['combined']:,} rows, the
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
"""
    DOC.parent.mkdir(parents=True, exist_ok=True)
    DOC.write_text(doc, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", type=Path, default=RAW_DIR)
    parser.add_argument("--train-size", type=int, default=20000)
    parser.add_argument("--test-size", type=int, default=8000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args(argv)

    raw_dir = args.raw_dir.resolve()
    raw_paths = {"train": raw_dir / TRAIN_RAW.name, "test": raw_dir / TEST_RAW.name}
    for path in raw_paths.values():
        if not path.exists():
            raise SystemExit(
                f"Missing {path}. Download the NSL-KDD files listed in "
                "docs/DATASET_REAL.md into data/raw/nsl_kdd/."
            )

    raw_frames, prepared, sampling = {}, {}, {}
    for split, path in raw_paths.items():
        raw = pd.read_csv(path, names=NSL_KDD_COLUMNS, skip_blank_lines=True)
        raw_frames[split] = raw
        mapped = map_raw_frame(raw, path.name)
        size = args.train_size if split == "train" else args.test_size
        prepared[split], sampling[split] = balanced_sample(mapped, size, args.seed)
        destination = TRAIN_PREPARED if split == "train" else TEST_PREPARED
        save_dataset(prepared[split], destination)

    combined = pd.concat([prepared["train"], prepared["test"]], ignore_index=True)
    combined = combined[FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN]]
    save_dataset(combined, COMBINED)

    manifest: dict[str, object] = {
        "dataset": "NSL-KDD (KDDTrain+ / KDDTest+)",
        "sources": {
            path.name: {
                "url": SOURCE_URLS[path.name],
                "sha256": _sha256(path),
                "bytes": int(path.stat().st_size),
            }
            for path in raw_paths.values()
        },
        "source_rows": {key: int(len(frame)) for key, frame in raw_frames.items()},
        "prepared_rows": {
            "train": int(len(prepared["train"])),
            "test": int(len(prepared["test"])),
            "combined": int(len(combined)),
        },
        "seed": args.seed,
        "columns": FEATURE_COLUMNS + [LABEL_COLUMN, ATTACK_COLUMN],
        "attack_family_mapping": {
            family: sorted(attacks) for family, attacks in ATTACK_FAMILIES.items()
        },
        "sampling": sampling,
        "estimations": {
            "unique_dst_ports": "round(1 + dst_host_srv_diff_host_rate * srv_count), clip 1..1000",
            "payload_entropy": "deterministic service SHA-256 offset + source/destination byte share, clip 0..8",
        },
        "absent_attack_types": ["c2_beacon", "exfiltration"],
        "outputs": {
            "prepared_train": str(TRAIN_PREPARED.relative_to(ROOT)),
            "prepared_test": str(TEST_PREPARED.relative_to(ROOT)),
            "combined": str(COMBINED.relative_to(ROOT)),
            "documentation": str(DOC.relative_to(ROOT)),
        },
    }
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    _write_documentation(manifest)

    print(
        json.dumps(
            {
                "prepared": manifest["prepared_rows"],
                "files": [str(TRAIN_PREPARED), str(TEST_PREPARED), str(COMBINED)],
                "manifest": str(MANIFEST),
                "documentation": str(DOC),
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
