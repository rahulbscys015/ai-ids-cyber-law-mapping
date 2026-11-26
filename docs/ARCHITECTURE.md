# Architecture

## Design goal

Provide a small, auditable detection pipeline that turns raw network-flow records into alerts an analyst can explain and a compliance team can act on. Every stage is a separate module with a testable interface.

## Stages

| Stage | Module | Input | Output |
| --- | --- | --- | --- |
| 1. Data | `ai_ids.data` | CSV or generator parameters | Validated `DataFrame` |
| 2. Preprocessing | `ai_ids.features` | Feature columns | Scaled + one-hot numeric matrix |
| 3. Detection | `ai_ids.model` | Numeric matrix | Score, flag, category, confidence, severity, source |
| 4. Explanation | `ai_ids.explain` | Flagged records + benign baseline | Ranked feature contributions |
| 5. Legal mapping | `ai_ids.law_mapping` | Category + observed features | Framework references and response actions |
| 6. Reporting | `ai_ids.alerting` | Alerts + summary | JSON, Markdown, HTML |
| 7. Orchestration | `ai_ids.pipeline`, `ai_ids.cli` | CLI arguments | End-to-end run |

## Detection logic

The model bundle contains three fitted objects:

1. **ColumnTransformer** — standardises 18 numeric features and one-hot encodes 3 categorical features (33 model inputs in total).
2. **IsolationForest** — fitted only on flows labelled `normal`. Its raw `score_samples` output is negated so that higher values mean more anomalous. The decision threshold is the `0.99` quantile of benign training scores, so roughly one percent of benign traffic is expected to exceed it.
3. **RandomForestClassifier** — fitted on all labelled flows to assign an attack category and a confidence value.

A flow raises an alert when either detector fires:

```text
alert = (anomaly_score >= threshold) OR
        (predicted_category != "normal" AND confidence >= 0.75)
```

The `detection_source` field records which condition fired. The hybrid rule is deliberate: single-flow anomaly scores can miss low-entropy attacks such as periodic C2 beaconing and short privilege-escalation sessions, while the classifier was trained to recognise those patterns.

Severity starts from the category (for example exfiltration and U2R are Critical, probe is Medium) and is escalated when the anomaly score exceeds 1.3x or 1.6x the calibrated threshold.

## Explanation method

Explanations use a model-agnostic perturbation approach:

1. Compute the anomaly score of the alert.
2. For each of the 21 input features, reset that feature to a benign baseline value (median for numeric, mode for categorical) and rescore.
3. `contribution = original_score - perturbed_score`. A positive contribution means the observed value increased the anomaly score.
4. Rank features by contribution and keep the top five, with a human-readable reason for each.

This is deterministic, auditable and independent of SHAP. It measures sensitivity of the deployed model rather than a surrogate approximation.

## Legal mapping method

`LawMappingEngine` reads `config/law_rules.json`:

- Category rules fire on the classified attack type and supply framework references plus response actions.
- Feature triggers add controls when an observed value crosses a threshold, for example `failed_logins >= 5` adds PCI DSS Req 8.3.1.
- Results are deduplicated by `(framework, reference)` and included verbatim in each alert.

The legal layer never influences the detection decision. It enriches the alert after detection, which keeps the model explainable and the mapping separately reviewable.

## Persistence

`IDSModel.save()` writes a single `joblib` bundle containing the preprocessor, both estimators, threshold, class list, settings and training metadata. `IDSModel.load()` restores an identical scoring pipeline. The bundle is reproducible from `python -m ai_ids train`.

## Failure handling

- Missing required columns raise `ValueError` during load or training.
- Scoring before fitting raises `RuntimeError`.
- Empty explanation inputs return an empty list rather than failing the run.
- Unknown attack categories fall back to the `unknown` mapping rules.

## Extension points

| Goal | Change |
| --- | --- |
| Use a real dataset | Replace `--input` with a CSV containing the documented 21 feature columns |
| Add a framework | Append entries to `config/law_rules.json` |
| Change detection sensitivity | Tune `anomaly_threshold_quantile` or `classifier_confidence_threshold` |
| Swap the anomaly model | Replace `self.forest` with any estimator exposing `fit` and `score_samples` |
| Add an output format | Add a renderer in `ai_ids.alerting` and call it from `save_reports` |
