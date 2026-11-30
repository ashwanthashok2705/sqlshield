"""Read-only local dataset audit. No models, NumPy arrays, SQL or downloads."""

import itertools
import json
import re
from pathlib import Path

from ml.evaluation.curation import propose_curation
from ml.evaluation.data import Dataset, EvaluationError, Sample, audit, digest, load_csv, overlap, sha256_file


def load_http(path: Path, dataset_id: str) -> Dataset:
    if path.stat().st_size > 67108864:
        raise EvaluationError("HTTP dataset exceeds budget.")
    result = Dataset(dataset_id, sha256_file(path), [], kind="raw_http_not_sqli_labeled")
    pieces = []

    def append():
        if pieces:
            text = "".join(pieces)
            result.samples.append(
                Sample("sample_" + digest(result.sha256 + ":" + str(len(result.samples)))[:20], text, None)
            )
            result.rows_seen += 1

    try:
        with path.open(encoding="utf-8", newline="") as stream:
            while True:
                line = stream.readline(1048577)
                if not line:
                    break
                if len(line) > 1048576 or len(result.samples) >= 150000:
                    result.complete = False
                    result.issues["record_budget"] += 1
                    break
                if re.fullmatch(r"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) .* HTTP/1\.[01]\r?\n?", line):
                    append()
                    pieces = []
                if sum(map(len, pieces)) + len(line) > 1048576:
                    result.complete = False
                    result.issues["record_budget"] += 1
                    break
                pieces.append(line)
            if result.complete:
                append()
    except UnicodeError:
        result.complete = False
        result.issues["encoding_failure"] += 1
    return result


def load_parquet_metadata(path: Path, dataset_id: str) -> tuple[Dataset, dict]:
    """Explicit data-only operation using installed PyArrow; never load NPZ/NPY."""
    if path.suffix != ".parquet" or path.stat().st_size > 16777216:
        raise EvaluationError("Unsupported metadata file or size.")
    result = Dataset(dataset_id, sha256_file(path), [])
    import pyarrow.parquet as pq

    table = pq.ParquetFile(path)
    columns = {"raw_query", "normalized_query", "target", "group_id"}
    if not columns <= set(table.schema.names) or table.metadata.num_rows > 250000:
        raise EvaluationError("Invalid metadata schema or row budget.")
    normalizations = {}
    for batch in table.iter_batches(batch_size=4096, columns=sorted(columns)):
        for row in batch.to_pylist():
            index = result.rows_seen
            result.rows_seen += 1
            label = row["target"]
            if type(label) is not int or label not in (0, 1):
                result.issues["invalid_label"] += 1
                label = None
            text = row["raw_query"]
            if type(text) is not str:
                result.issues["invalid_text"] += 1
                continue
            result.samples.append(
                Sample(
                    "sample_" + digest(result.sha256 + ":" + str(index))[:20],
                    text,
                    label,
                    group=digest(str(row["group_id"])) if row["group_id"] is not None else None,
                )
            )
            normalizations.setdefault(digest(text), set()).add(digest(str(row["normalized_query"])))
    return result, normalizations


def audit_repository(root: Path, *, include_parquet: bool = False) -> dict:
    a = load_csv(
        root / "ml/data/raw/dataset_a/Normal &Malicious SQLi.csv",
        "raw_a",
        text_column="Query",
        label_column="Type Attack",
        labels={"normal": 0, "malicious": 1},
    )
    b = load_csv(
        root / "ml/data/raw/dataset_b/SQLI_Dataset.csv",
        "raw_b",
        text_column=None,
        label_column="label",
        labels={"0": 0, "1": 1},
    )
    d = load_csv(
        root / "ml/data/raw/dataset_d/dataset_sample.csv",
        "raw_d",
        text_column="full_query",
        label_column="label",
        labels={"0": 0, "1": 1},
        group_column="query_template_id",
    )
    reports = [audit(x) for x in (a, b, d)]
    result = {
        "datasets": reports,
        "raw_a_vs_d": overlap(a.samples, d.samples),
        "processed_split_overlap": {"status": "NOT_MEASURED", "reason": "parquet inspection not selected"},
        "provenance": "local metadata claims only; no publishers contacted",
    }
    result["curation_proposals_not_applied"] = {
        dataset.dataset_id: propose_curation(dataset)[1] for dataset in (a, b, d)
    }
    result["metadata_identity_checks"] = []
    for name, dataset, filename in (
        ("a", a, "Normal &Malicious SQLi.csv"),
        ("b", b, "SQLI_Dataset.csv"),
        ("d", d, "dataset_sample.csv"),
    ):
        metadata_path = root / ("ml/data/raw/dataset_" + name + "/metadata.json")
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        expected = metadata.get("sha256", metadata.get("sample_sha256"))
        claimed_size = metadata.get("file_size_bytes", metadata.get("sample_file_size_bytes"))
        actual_size = (metadata_path.parent / filename).stat().st_size
        result["metadata_identity_checks"].append(
            {
                "dataset_id": dataset.dataset_id,
                "local_claim_hash_matches": dataset.sha256 == expected,
                "metadata_sha256": sha256_file(metadata_path),
                "actual_bytes": actual_size,
                "claimed_bytes": claimed_size,
                "independent_origin_verified": False,
            }
        )
    del b, d
    c = []
    for name in ("normalTrafficTraining", "normalTrafficTest", "anomalousTrafficTest"):
        dataset = load_http(root / ("ml/data/raw/dataset_c/" + name + ".txt"), "csic_" + name.lower())
        reports.append(audit(dataset))
        c.append(dataset)
    result["csic_normal_train_vs_test"] = overlap(c[0].samples, c[1].samples)
    result["csic_label_limitation"] = (
        "Normal/anomalous HTTP labels do not identify SQLi; anomalous requests may be other attacks."
    )
    del c
    if include_parquet:
        splits, norm_map = {}, {}
        for role in ("train", "val", "test"):
            dataset, norms = load_parquet_metadata(
                root / ("ml/data/processed/dataset_a/" + role + "_metadata.parquet"), "stored_a_" + role
            )
            reports.append(audit(dataset))
            splits[role] = dataset
            for key, values in norms.items():
                norm_map.setdefault(key, set()).update(values)
        result["processed_split_overlap"] = {
            left + "_vs_" + right: overlap(splits[left].samples, splits[right].samples)
            for left, right in itertools.combinations(splits, 2)
        }
        result["raw_to_stored_a"] = {
            "raw_rows": len(a.samples),
            "stored_rows": sum(len(x.samples) for x in splits.values()),
            "distinct_raw_missing_from_stored": len(
                {digest(s.text) for s in a.samples} - {digest(s.text) for x in splits.values() for s in x.samples}
            ),
            "same_raw_multiple_stored_normalizations": sum(len(v) > 1 for v in norm_map.values()),
        }
    return result
