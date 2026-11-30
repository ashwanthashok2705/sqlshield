"""Reproducible Phase 16.5 replacement export. Never loads existing artifacts.

CRS-derived cases remain Apache-2.0; generated benign fixtures in this file are
dedicated to CC0. This is a bounded qualification corpus, not a production benchmark.
"""

import hashlib
import importlib.metadata
import json
import random
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, "/app")

import joblib
import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from ml.src.config import PreprocessingConfig
from ml.src.preprocessing.group_splitter import GroupAwareSplitter, QueryTemplateFingerprinter
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline
from ml.src.training.train_linear_svm import LinearSVMTrainer

OUT = Path("/app/ml/artifacts")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def corpus(rows, include_generated=True):
    if include_generated:
        rng = random.Random(16523)
        # Known-intended read-only SQL is syntax/execution-checked on an in-memory
        # SQLite fixture. No imported CRS SQL is ever executed.
        templates = [
            "SELECT {n}",
            "SELECT {n} + 1",
            "SELECT {n} * 2",
            "SELECT abs(-{n})",
            "SELECT length('{word}')",
            "SELECT lower('{word}')",
            "SELECT upper('{word}')",
            "SELECT substr('{word}',1,3)",
            "SELECT {n} AS item_id",
            "SELECT '{word}' AS name",
            "SELECT {n} BETWEEN 1 AND 10000",
            "SELECT coalesce(NULL,{n})",
            "SELECT round({n}/3.0,2)",
            "SELECT '{word}' || ' item'",
            "SELECT {n} % 7",
            "SELECT CASE WHEN {n}>10 THEN 1 ELSE 0 END",
        ]
        with sqlite3.connect(":memory:") as db:
            for number, template in enumerate(templates):
                for _ in range(60):
                    word = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12))
                    text = template.format(n=rng.randint(1, 9999), word=word)
                    db.execute(text).fetchall()
                    rows.append(
                        {
                            "text": text,
                            "label": 0,
                            "group": "generated_sql_" + str(number),
                            "source_file": "CC0 generated SQLite-verified SELECT",
                        }
                    )
        plain = [
            "catalog item {}",
            "customer reference {}",
            "office supplies {}",
            "delivery city {}",
            "inventory code {}",
            "product description {}",
            "order tracking {}",
            "support ticket {}",
            "warehouse location {}",
            "search phrase {}",
            "item name {}",
            "product {}",
        ]
        for number, template in enumerate(plain):
            for _ in range(60):
                word = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(12))
                rows.append(
                    {
                        "text": template.format(word),
                        "label": 0,
                        "group": "generated_text_" + str(number),
                        "source_file": "CC0 generated ordinary parameter",
                    }
                )
    # Connected families prevent exact/structural duplicates crossing sources.
    fingerprinter = QueryTemplateFingerprinter()
    parent = {}

    def find(value):
        parent.setdefault(value, value)
        if parent[value] != value:
            parent[value] = find(parent[value])
        return parent[value]

    def union(a, b):
        parent[find(a)] = find(b)

    labels = {}
    for row in rows:
        row["canonical"] = " ".join(row["text"].split()).casefold()
        row["fingerprint"] = fingerprinter.compute_fingerprint(row["text"])
        row["group"] = row.get("group", "crs_" + row["fingerprint"])
        union(row["group"], "fp_" + row["fingerprint"])
        labels.setdefault(row["canonical"], set()).add(row["label"])
    conflicts = {key for key, value in labels.items() if len(value) > 1}
    unique = {}
    for row in rows:
        if row["canonical"] not in conflicts:
            row["group"] = find(row["group"])
            unique.setdefault(row["canonical"], row)
    return list(unique.values()), len(conflicts)


def metrics(y, probability):
    predicted = (probability >= 0.21).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {
        "accuracy": accuracy_score(y, predicted),
        "precision": precision_score(y, predicted, zero_division=0),
        "recall": recall_score(y, predicted, zero_division=0),
        "f1": f1_score(y, predicted, zero_division=0),
        "roc_auc": roc_auc_score(y, probability),
        "pr_auc": average_precision_score(y, probability),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "false_positive_rate": float(fp / (fp + tn)),
        "false_negative_rate": float(fn / (fn + tp)),
        "support": int(len(y)),
    }


def main():
    start = time.monotonic()
    input_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/ml_acceptance/qualified_crs_cases.json")
    data = json.loads(input_path.read_text())
    rows, conflicts = corpus(data, include_generated=not data[0].get("publisher_template", False))
    frame = pd.DataFrame(rows)
    y = frame["label"].to_numpy()
    groups = frame["group"].to_numpy()
    split = GroupAwareSplitter(random_seed=16523).split(frame, y, groups, query_text_col="text")
    assert not split.has_group_leakage and not split.has_duplicate_leakage
    train, validation, test = split.train_idx, split.val_idx, split.test_idx
    for index in (train, validation, test):
        assert set(y[index]) == {0, 1}
    config = PreprocessingConfig(base_dir="/app")
    pipeline = SQLShieldPreprocessingPipeline(config)
    x_train = pipeline.fit_transform(frame.iloc[train]["text"].tolist())
    x_validation = pipeline.transform(frame.iloc[validation]["text"].tolist())
    trainer = LinearSVMTrainer(C=1.0, class_weight="balanced", random_state=16523)
    trainer.fit(x_train, y[train], groups=groups[train])
    validation_metrics = metrics(y[validation], trainer.predict_proba(x_validation))
    # Test partition is evaluated once after model/threshold are fixed.
    x_test = pipeline.transform(frame.iloc[test]["text"].tolist())
    test_metrics = metrics(y[test], trainer.predict_proba(x_test))
    numeric = pipeline.feature_extractor.transform(frame.iloc[train]["text"].tolist()).toarray()
    benign = numeric[y[train] == 0]
    forest = IsolationForest(n_estimators=100, contamination=0.05, random_state=16523, n_jobs=1).fit(benign)
    for relative in ["models", "preprocessing", "anomaly", "explainability"]:
        (OUT / relative).mkdir(parents=True, exist_ok=True)
    joblib.dump(trainer.model, OUT / "models/champion_model.joblib")
    joblib.dump(pipeline, OUT / "preprocessing/fitted_pipeline.joblib")
    joblib.dump(pipeline.feature_extractor, OUT / "preprocessing/feature_extractor.joblib")
    joblib.dump(forest, OUT / "anomaly/isolation_forest_model.joblib")
    rng = np.random.default_rng(16523)
    selected = np.concatenate(
        [
            rng.choice(np.flatnonzero(y[train] == label), min(75, int(sum(y[train] == label))), replace=False)
            for label in (0, 1)
        ]
    )
    sparse.save_npz(OUT / "explainability/background_sample.npz", x_train[selected])
    means, stds = benign.mean(axis=0), benign.std(axis=0)
    stds[stds == 0] = 1
    anomaly = {
        "model_id": "PHASE16_5_REPLACEMENT_IF",
        "threshold": float(-forest.offset_),
        "feature_names": pipeline.feature_extractor.feature_names_,
        "feature_means": means.tolist(),
        "feature_stds": stds.tolist(),
    }
    (OUT / "anomaly/isolation_forest_metadata.json").write_text(json.dumps(anomaly, indent=2))
    meta = {
        "experiment_id": "PHASE16_5_REPLACEMENT_SVM",
        "model_version": "uat-replacement-1",
        "feature_dimension": x_train.shape[1],
        "optimal_threshold": 0.21,
        "validation_metrics": validation_metrics,
        "held_out_test_metrics": test_metrics,
        "dataset_scope": "Traceable qualification corpus; see source and corpus manifests; not production population accuracy",
    }
    (OUT / "models/champion_model_metadata.json").write_text(json.dumps(meta, indent=2))
    (OUT / "preprocessing/feature_metadata.json").write_text(
        json.dumps({"total_features": x_train.shape[1], "feature_names": pipeline.feature_names_})
    )
    # Establish newly generated file identities BEFORE any deserialization.
    exported = {p.relative_to(OUT).as_posix(): digest(p) for p in OUT.rglob("*") if p.is_file()}
    versions = {
        name: importlib.metadata.version(name)
        for name in ["numpy", "scipy", "scikit-learn", "joblib", "shap", "pandas"]
    }
    split_counts = {
        name: {
            "total": len(index),
            "benign": int(sum(y[index] == 0)),
            "attack": int(sum(y[index] == 1)),
            "groups": len(set(groups[index])),
        }
        for name, index in [("train", train), ("validation", validation), ("test", test)]
    }
    manifest = {
        "status": "NEWLY_TRAINED_QUALIFICATION_REPLACEMENT",
        "original_artifacts_loaded": False,
        "seed": 16523,
        "fixed_operating_threshold": 0.21,
        "conflicting_texts_removed": conflicts,
        "split_counts": split_counts,
        "zero_group_leakage": True,
        "zero_duplicate_leakage": True,
        "training_groups_used_for_calibration": True,
        "feature_dimension": x_train.shape[1],
        "versions": versions,
        "artifacts": exported,
        "validation_metrics": validation_metrics,
        "test_metrics": test_metrics,
        "elapsed_seconds": time.monotonic() - start,
        "script_sha256": digest(Path(__file__)),
        "dataset_sha256": digest(input_path),
        "scope_limitations": [
            "Small curated corpus; no claim of original-model accuracy",
            "Published-source replacement and earlier synthetic/CRS attempt are kept distinct; see input hash",
            "Published labels may have residual noise and the selected corpus is not a production-population oracle",
            "No production model or threshold changed",
        ],
    }
    (OUT / "replacement_manifest.json").write_text(json.dumps(manifest, indent=2))
    print(json.dumps(manifest), flush=True)


if __name__ == "__main__":
    main()
