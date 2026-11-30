"""Bounded text/CSV inspection and conservative leakage grouping, never SQL execution."""

import csv
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import unquote


class EvaluationError(ValueError):
    """Fixed messages only; no source values or exception text."""


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def fingerprint(text: str, *, template: bool = False) -> str:
    """Audit-only grouping, NOT production feature preprocessing or SQL parsing."""
    normalized = unicodedata.normalize("NFC", text)
    for _ in range(3):
        decoded = unquote(normalized)
        if decoded == normalized:
            break
        normalized = decoded
    normalized = " ".join(normalized.casefold().split())
    if template:
        normalized = re.sub(r"0x[0-9a-f]+", "hex_literal", normalized)
        normalized = re.sub(r"'[^']*'|\"[^\"]*\"", "quoted_literal", normalized)
        normalized = re.sub(r"\b\d+(?:\.\d+)?\b", "number_literal", normalized)
    return digest(normalized)


@dataclass(frozen=True)
class Sample:
    sample_id: str
    text: str = field(repr=False)
    label: int | None
    category: str = "unclassified"
    group: str | None = None


@dataclass
class Dataset:
    dataset_id: str
    sha256: str
    samples: list[Sample]
    kind: str = "text"
    provenance: str = "LOCAL_UNVERIFIED"
    issues: Counter = field(default_factory=Counter)
    complete: bool = True
    rows_seen: int = 0


def sha256_file(path: Path) -> str:
    if path.is_symlink() or path.is_junction() or not path.is_file():
        raise EvaluationError("A regular non-linked file is required.")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def label_value(value: object, mapping: dict[str, int]) -> int | None:
    return mapping.get(value.strip().casefold()) if isinstance(value, str) else None


def load_csv(
    path: Path,
    dataset_id: str,
    *,
    text_column: str | None,
    label_column: str,
    labels: dict[str, int],
    group_column: str | None = None,
    max_rows: int = 250000,
    max_bytes: int = 134217728,
) -> Dataset:
    if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", dataset_id):
        raise EvaluationError("Invalid dataset identifier.")
    if (
        type(max_rows) is not int
        or not 1 <= max_rows <= 250000
        or type(max_bytes) is not int
        or not 1 <= max_bytes <= 134217728
        or not labels
        or any(type(k) is not str or type(v) is not int or v not in (0, 1) for k, v in labels.items())
    ):
        raise EvaluationError("Invalid dataset budgets or explicit label mapping.")
    if path.stat().st_size > max_bytes:
        raise EvaluationError("Dataset exceeds the file budget.")
    result = Dataset(dataset_id, sha256_file(path), [], kind="text" if text_column else "feature_vectors")
    previous_limit = csv.field_size_limit(1048576)
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.DictReader(stream, strict=True)
            columns = reader.fieldnames or []
            if (
                len(columns) != len(set(columns))
                or label_column not in columns
                or (text_column and text_column not in columns)
            ):
                raise EvaluationError("Dataset schema is missing or ambiguous.")
            for index, row in enumerate(reader):
                if index >= max_rows:
                    result.complete = False
                    result.issues["row_budget"] += 1
                    break
                result.rows_seen += 1
                if None in row or any(v is None for v in row.values()):
                    result.issues["malformed_row"] += 1
                    continue
                label = label_value(row[label_column], labels)
                if label is None:
                    result.issues["invalid_or_missing_label"] += 1
                text = (
                    row[text_column]
                    if text_column
                    else json.dumps([row[c] for c in columns if c != label_column], separators=(",", ":"))
                )
                if not text_column and any(not row[c].strip() for c in columns if c != label_column):
                    result.issues["missing_feature"] += 1
                group = digest(row[group_column]) if group_column and row.get(group_column, "").strip() else None
                result.samples.append(
                    Sample("sample_" + digest(result.sha256 + ":" + str(index))[:20], text, label, group=group)
                )
    except (UnicodeError, csv.Error):
        result.complete = False
        result.issues["encoding_or_parse_failure"] += 1
    finally:
        csv.field_size_limit(previous_limit)
    return result


def audit(dataset: Dataset) -> dict:
    exact, normalized, templates = defaultdict(list), defaultdict(list), defaultdict(list)
    issues = dataset.issues.copy()
    lengths = []
    labels = Counter()
    for sample in dataset.samples:
        lengths.append(len(sample.text))
        labels[str(sample.label) if sample.label in (0, 1) else "unknown"] += 1
        if not sample.text.strip():
            issues["empty_sample"] += 1
        if len(sample.text) > 8192:
            issues["exceeds_detection_length"] += 1
        if "\ufffd" in sample.text or "\x00" in sample.text:
            issues["suspicious_encoding_or_nul"] += 1
        if "\ufffd" in sample.text:
            issues["replacement_character"] += 1
        if "\x00" in sample.text:
            issues["nul_character"] += 1
        exact[digest(sample.text)].append(sample.label)
        normalized[fingerprint(sample.text) if dataset.kind == "text" else digest(sample.text)].append(sample.label)
        templates[fingerprint(sample.text, template=True) if dataset.kind == "text" else digest(sample.text)].append(
            sample.label
        )
    conflicts = sum(len({v for v in values if v in (0, 1)}) > 1 for values in exact.values())
    return {
        "dataset_id": dataset.dataset_id,
        "sha256": dataset.sha256,
        "provenance": dataset.provenance,
        "kind": dataset.kind,
        "complete": dataset.complete,
        "rows_seen": dataset.rows_seen,
        "parsed_samples": len(dataset.samples),
        "class_balance": dict(sorted(labels.items())),
        "issues": dict(sorted(issues.items())),
        "exact_duplicate_excess": sum(len(v) - 1 for v in exact.values()),
        "conflicting_exact_groups": conflicts,
        "normalized_duplicate_excess": sum(len(v) - 1 for v in normalized.values()),
        "template_duplicate_excess": sum(len(v) - 1 for v in templates.values()),
        "length": {
            "min": min(lengths) if lengths else None,
            "max": max(lengths) if lengths else None,
            "mean": sum(lengths) / len(lengths) if lengths else None,
        },
        "near_duplicate_method": "audit_template_v1_conservative_not_semantic",
    }


def overlap(left: list[Sample], right: list[Sample]) -> dict[str, int]:
    return {
        "exact_groups": len({digest(s.text) for s in left} & {digest(s.text) for s in right}),
        "normalized_groups": len({fingerprint(s.text) for s in left} & {fingerprint(s.text) for s in right}),
        "template_groups": len(
            {fingerprint(s.text, template=True) for s in left} & {fingerprint(s.text, template=True) for s in right}
        ),
        "provided_groups": len({s.group for s in left if s.group} & {s.group for s in right if s.group}),
    }


def split_groups(samples: list[Sample], *, seed: int = 42) -> dict[str, list[Sample]]:
    """Group-union greedy class balancing; approximate ratios, no claim of iid splits."""
    roles = {"train": 0.55, "calibration": 0.15, "threshold_selection": 0.15, "final_test": 0.15}
    if any(type(s.label) is not int or s.label not in (0, 1) for s in samples):
        raise EvaluationError("Splitting requires valid binary labels.")
    if len({s.sample_id for s in samples}) != len(samples):
        raise EvaluationError("Sample identifiers must be unique.")
    parent = list(range(len(samples)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    seen = {}
    for index, sample in enumerate(samples):
        for key in (
            "exact:" + digest(sample.text),
            "normalized:" + fingerprint(sample.text),
            "template:" + fingerprint(sample.text, template=True),
            "provided:" + sample.group if sample.group else None,
        ):
            if key is None:
                continue
            if key in seen:
                parent[find(index)] = find(seen[key])
            else:
                seen[key] = index
    groups = defaultdict(list)
    for index, sample in enumerate(samples):
        groups[find(index)].append(sample)
    ordered = sorted(groups.values(), key=lambda g: (-len(g), digest(str(seed) + ":" + min(s.sample_id for s in g))))
    totals = Counter(s.label for s in samples)
    counts = {role: Counter() for role in roles}
    result = {role: [] for role in roles}
    for group in ordered:
        group = sorted(group, key=lambda s: s.sample_id)
        group_counts = Counter(s.label for s in group)

        def cost(role, group_counts=group_counts):
            return sum(
                (
                    (counts[role][label] + group_counts[label] - totals[label] * roles[role]) ** 2
                    - (counts[role][label] - totals[label] * roles[role]) ** 2
                )
                / max(1, totals[label] * roles[role])
                for label in (0, 1)
            )

        role = min(roles, key=lambda r: (cost(r), digest(str(seed) + r + group[0].sample_id)))
        result[role].extend(group)
        counts[role].update(group_counts)
    return result
