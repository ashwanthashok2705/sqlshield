import csv
import itertools

import pytest

from ml.evaluation.data import Dataset, EvaluationError, Sample, audit, digest, load_csv, overlap, split_groups


def csv_file(tmp_path, rows, header=("text", "label")):
    path = tmp_path / "dataset.csv"
    with path.open("w", encoding="utf-8", newline="") as output:
        writer = csv.writer(output)
        writer.writerow(header)
        writer.writerows(rows)
    return path


def test_loader_never_converts_unknown_labels_to_benign(tmp_path):
    path = csv_file(tmp_path, [("one", "normal"), ("two", "malicious"), ("three", "unknown"), ("four", "")])
    dataset = load_csv(
        path, "test_data", text_column="text", label_column="label", labels={"normal": 0, "malicious": 1}
    )
    assert [s.label for s in dataset.samples] == [0, 1, None, None]
    result = audit(dataset)
    assert result["issues"]["invalid_or_missing_label"] == 2
    assert result["class_balance"] == {"0": 1, "1": 1, "unknown": 2}
    assert "three" not in str(result)


def test_duplicate_conflict_encoding_empty_and_oversized():
    dataset = Dataset(
        "fixture",
        "a" * 64,
        [
            Sample("one", "private", 0),
            Sample("two", "private", 1),
            Sample("three", "", 0),
            Sample("four", "x" * 8193, 0),
            Sample("five", "bad\ufffd", 0),
        ],
    )
    result = audit(dataset)
    assert result["exact_duplicate_excess"] == 1 and result["conflicting_exact_groups"] == 1
    assert result["issues"]["empty_sample"] == 1
    assert result["issues"]["exceeds_detection_length"] == 1
    assert result["issues"]["suspicious_encoding_or_nul"] == 1


def test_leakage_checks_include_all_views_and_pairs():
    left = [Sample("a", "SELECT 1", 0, group="shared")]
    right = [Sample("b", "select%201", 1, group="shared"), Sample("c", "select 2", 1)]
    result = overlap(left, right)
    assert result == {"exact_groups": 0, "normalized_groups": 1, "template_groups": 1, "provided_groups": 1}


def test_group_splits_deterministic_order_independent_and_no_leakage():
    samples = [Sample(f"s{i}", "text_" + digest(str(i))[:20], i % 2) for i in range(80)]
    samples += [
        Sample("duplicate", samples[0].text, 0),
        Sample("variant", "text_" + digest("related")[:20], 1, group="external"),
    ]
    samples[1] = Sample("s1", samples[1].text, 1, group="external")
    split = split_groups(samples, seed=42)
    assert split == split_groups(list(reversed(samples)), seed=42)
    assert sum(map(len, split.values())) == len(samples)
    assert all(split.values())
    for a, b in itertools.combinations(split, 2):
        assert not any(overlap(split[a], split[b]).values())
    assert split_groups([], seed=42) == {r: [] for r in ("train", "calibration", "threshold_selection", "final_test")}


@pytest.mark.parametrize("label", [None, True, -1, 2, "0"])
def test_split_rejects_invalid_labels(label):
    with pytest.raises(EvaluationError):
        split_groups([Sample("one", "text", label)])


def test_malformed_rows_and_schema_are_not_silently_skipped(tmp_path):
    path = csv_file(tmp_path, [("one", "0", "extra"), ("two",)])
    dataset = load_csv(path, "fixture", text_column="text", label_column="label", labels={"0": 0})
    assert dataset.issues["malformed_row"] == 2 and not dataset.samples
    path = csv_file(tmp_path, [("one", "0")], header=("text", "text"))
    with pytest.raises(EvaluationError):
        load_csv(path, "fixture", text_column="text", label_column="label", labels={"0": 0})


def test_budget_and_invalid_utf8_are_explicit(tmp_path):
    path = csv_file(tmp_path, [("one", "0"), ("two", "1")])
    dataset = load_csv(path, "fixture", text_column="text", label_column="label", labels={"0": 0, "1": 1}, max_rows=1)
    assert not dataset.complete and dataset.issues["row_budget"] == 1
    with pytest.raises(EvaluationError):
        load_csv(path, "fixture", text_column="text", label_column="label", labels={}, max_bytes=1)
    path.write_bytes(b"text,label\n\xff,0")
    dataset = load_csv(path, "fixture", text_column="text", label_column="label", labels={"0": 0})
    assert not dataset.complete and dataset.issues["encoding_or_parse_failure"] == 1


def test_feature_vectors_are_audited_as_features(tmp_path):
    path = csv_file(tmp_path, [("3", "1"), ("3", "1")], header=("feature", "label"))
    dataset = load_csv(path, "fixture", text_column=None, label_column="label", labels={"1": 1})
    assert dataset.kind == "feature_vectors" and audit(dataset)["exact_duplicate_excess"] == 1
