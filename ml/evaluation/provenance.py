"""Local identity manifest; deliberately incapable of attesting independent trust."""

import importlib.metadata
from pathlib import Path

from ml.evaluation.data import EvaluationError, sha256_file

ARTIFACTS = {
    "models/champion_model.joblib": ("Calibrated LinearSVC", 15052),
    "models/champion_model_metadata.json": ("JSON model metadata", 15052),
    "preprocessing/fitted_pipeline.joblib": ("Fitted preprocessing pipeline", 15052),
    "preprocessing/feature_extractor.joblib": ("Engineered feature extractor", 52),
    "preprocessing/feature_metadata.json": ("JSON feature metadata", 15052),
    "anomaly/isolation_forest_model.joblib": ("IsolationForest", 52),
    "anomaly/isolation_forest_metadata.json": ("JSON anomaly metadata", 52),
    "explainability/background_sample.npz": ("Sparse numeric background", 15052),
}


def manifest(root: Path) -> dict:
    versions = {}
    for name in ("numpy", "scipy", "scikit-learn", "joblib", "shap", "xgboost", "pandas", "pyarrow"):
        try:
            versions[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            versions[name] = None
    return {
        "schema_version": 1,
        "provenance_status": "NOT_ESTABLISHED",
        "loading_approved": False,
        "training_code_version": None,
        "dataset_version": None,
        "training_library_versions": None,
        "verified_export_timestamp": None,
        "independent_trust_record": None,
        "inspected_environment_versions_not_training_versions": versions,
        "artifacts": [
            {
                "artifact_name": name,
                "sha256": sha256_file(root / "ml/artifacts" / name),
                "model_type_expected_from_source": kind,
                "expected_feature_dimension_from_metadata": dimension,
                "deserialized_shape_verified": False,
                "provenance_status": "NOT_ESTABLISHED",
            }
            for name, (kind, dimension) in ARTIFACTS.items()
        ],
    }


def validate_manifest(data: dict) -> None:
    expected_keys = {
        "schema_version",
        "provenance_status",
        "loading_approved",
        "training_code_version",
        "dataset_version",
        "training_library_versions",
        "verified_export_timestamp",
        "independent_trust_record",
        "inspected_environment_versions_not_training_versions",
        "artifacts",
    }
    if (
        set(data) != expected_keys
        or type(data.get("schema_version")) is not int
        or data.get("schema_version") != 1
        or data.get("provenance_status") != "NOT_ESTABLISHED"
        or data.get("loading_approved") is not False
        or data.get("independent_trust_record") is not None
    ):
        raise EvaluationError("A local identity manifest cannot promote artifact trust or authorize loading.")
    import re

    entries = data.get("artifacts", [])
    if len(entries) != 8 or {e.get("artifact_name") for e in entries} != set(ARTIFACTS):
        raise EvaluationError("Manifest must identify exactly the eight known artifacts.")
    for entry in entries:
        name = entry["artifact_name"]
        if (
            set(entry)
            != {
                "artifact_name",
                "sha256",
                "model_type_expected_from_source",
                "expected_feature_dimension_from_metadata",
                "deserialized_shape_verified",
                "provenance_status",
            }
            or type(entry.get("sha256")) is not str
            or re.fullmatch(r"[a-f0-9]{64}", entry["sha256"]) is None
            or entry.get("model_type_expected_from_source") != ARTIFACTS[name][0]
            or entry.get("expected_feature_dimension_from_metadata") != ARTIFACTS[name][1]
            or entry.get("deserialized_shape_verified") is not False
            or entry.get("provenance_status") != "NOT_ESTABLISHED"
        ):
            raise EvaluationError("Invalid artifact identity record.")
