"""Controlled labeled regression corpus, not independent real-world accuracy data."""

import json
import re
from pathlib import Path
from types import SimpleNamespace as NS

from ml.evaluation.adapters import AnomalyAdapter, HybridAdapter, Identity, SVMAdapter
from ml.evaluation.data import Dataset, EvaluationError, Sample, digest, sha256_file
from ml.evaluation.runner import CATEGORIES


def load_corpus(path: Path) -> tuple[Dataset, dict[str, str]]:
    if path.stat().st_size > 262144:
        raise EvaluationError("Controlled corpus exceeds budget.")
    data = Dataset(
        "controlled_security_v1", sha256_file(path), [], provenance="SYNTHETIC_CONTEXT_LABELS_NOT_REAL_WORLD"
    )
    variants = {}
    seen = {}
    with path.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream):
            if index >= 1000 or len(line) > 16384:
                raise EvaluationError("Controlled corpus exceeds row budget.")
            try:
                row = json.loads(line)
            except (ValueError, UnicodeError):
                raise EvaluationError("Malformed controlled corpus.") from None
            if (
                not isinstance(row, dict)
                or set(row) != {"id", "text", "label", "category", "variant_of", "rationale"}
                or type(row["label"]) is not int
                or row["label"] not in (0, 1)
                or type(row["text"]) is not str
                or not row["text"].strip()
                or len(row["text"]) > 8192
                or type(row["category"]) is not str
                or row["category"] not in CATEGORIES
                or type(row["rationale"]) is not str
                or not 1 <= len(row["rationale"]) <= 1024
                or type(row["id"]) is not str
                or re.fullmatch(r"case_[0-9]{3}", row["id"]) is None
                or row["id"] in seen
            ):
                raise EvaluationError("Invalid controlled corpus row.")
            if row["variant_of"] is not None:
                if (
                    type(row["variant_of"]) is not str
                    or row["variant_of"] not in seen
                    or seen[row["variant_of"]] != row["label"]
                ):
                    raise EvaluationError("Variant seed is missing.")
                variants[row["id"]] = row["variant_of"]
            seen[row["id"]] = row["label"]
            data.samples.append(
                Sample(
                    row["id"], row["text"], row["label"], row["category"], group=digest(row["variant_of"] or row["id"])
                )
            )
    data.rows_seen = len(data.samples)
    return data, variants


def fixtures():
    """Constant component-shaped stubs; never use truth labels as predictions."""
    svm = NS(
        predict=lambda text: NS(status="available", error_message=None, predicted_class=1, malicious_probability=0.25)
    )
    anomaly = NS(
        predict=lambda text: NS(
            status="available", error_message=None, is_anomaly=False, anomaly_score=0.45, threshold=0.5
        )
    )
    hybrid = NS(
        analyze=lambda **kw: NS(
            decision=NS(value="MONITOR"),
            hybrid_risk_score=25.0,
            degraded_mode=False,
            warnings=[],
            anomaly_result=None,
            ml_result=svm.predict(kw["input_text"]),
            rule_result=NS(status="available", error_message=None, matched_rule_ids=[]),
        )
    )
    return [
        SVMAdapter(svm, Identity("svm_fixture", "FIXTURE")),
        AnomalyAdapter(anomaly, Identity("anomaly_fixture", "FIXTURE")),
        HybridAdapter(hybrid, Identity("hybrid_fixture", "FIXTURE"), classification_risk_threshold=40.0),
    ]


def robustness(dataset, variants, adapter):
    lookup = {s.sample_id: s for s in dataset.samples}
    pairs, changed, missed, failed = 0, 0, 0, 0
    for variant, base in sorted(variants.items()):
        a, b = adapter.predict(lookup[base].text), adapter.predict(lookup[variant].text)
        pairs += 1
        if not a.healthy or not b.healthy:
            failed += 1
            continue
        changed += int(a.label != b.label)
        missed += int(lookup[variant].label == 1 and b.label == 0)
    return {
        "paired_variants": pairs,
        "classification_changes": changed,
        "malicious_variant_misses": missed,
        "failed_pairs": failed,
        "assumption": "encoding/case/whitespace variants in controlled parameter context",
        "evidence": adapter.identity.evidence,
    }
