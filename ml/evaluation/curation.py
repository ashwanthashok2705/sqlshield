"""Non-mutating proposed curation and threshold holdout admission."""

from collections import Counter, defaultdict

from ml.evaluation.data import Dataset, EvaluationError, digest, overlap
from ml.evaluation.metrics import binary, select_threshold, threshold_sweep


def propose_curation(dataset: Dataset) -> tuple[Dataset, dict]:
    """Never apply to existing stored splits/artifacts; return an in-memory proposal.

    Oversized/encoded/adversarial examples are not silently removed to improve a
    score. Invalid labels and exact conflicts require quarantine, never majority
    relabeling. Holdout curation needs a separately documented evaluation protocol.
    """
    if dataset.kind not in {"text", "feature_vectors"} or not dataset.complete:
        raise EvaluationError("Curation requires complete explicitly labeled data.")
    groups = defaultdict(set)
    for s in dataset.samples:
        if type(s.label) is int and s.label in (0, 1):
            groups[digest(s.text)].add(s.label)
    kept = []
    seen = set()
    reasons = Counter()
    for s in sorted(dataset.samples, key=lambda s: s.sample_id):
        key = digest(s.text)
        if type(s.label) is not int or s.label not in (0, 1):
            reasons["invalid_label"] += 1
        elif not s.text.strip():
            reasons["empty"] += 1
        elif len(groups[key]) > 1:
            reasons["conflicting_exact_labels"] += 1
        elif key in seen:
            reasons["duplicate"] += 1
        else:
            kept.append(s)
            seen.add(key)
    proposal = Dataset(dataset.dataset_id, dataset.sha256, kept, dataset.kind, dataset.provenance, rows_seen=len(kept))
    return proposal, {
        "original_records": len(dataset.samples),
        "source_rows_seen": dataset.rows_seen,
        "source_loader_issues": dict(dataset.issues),
        "proposed_records": len(kept),
        "quarantine_or_deduplicate": dict(reasons),
        "applied_to_repository": False,
        "performance_improvement_claimed": False,
    }


def candidate_on_protected_selection(
    selection: Dataset, final_test: Dataset, scores: list[float], *, max_fpr: float, minimum_recall: float = 0.9
) -> dict | None:
    """Select only on independent selection data, with explicit final-test exclusion."""
    if not selection.complete or not final_test.complete or not selection.samples or not final_test.samples:
        raise EvaluationError("Nonempty complete selection and protected final-test data are required.")
    if selection.kind != "text" or final_test.kind != "text":
        raise EvaluationError("Threshold selection requires comparable text datasets.")
    binary([s.label for s in final_test.samples])
    if {s.label for s in final_test.samples} != {0, 1}:
        raise EvaluationError("The protected final test must contain both classes.")
    if selection.sha256 == final_test.sha256 or any(overlap(selection.samples, final_test.samples).values()):
        raise EvaluationError("Selection data overlaps the protected final test; threshold selection refused.")
    rows = threshold_sweep([s.label for s in selection.samples], scores, [0, 0.1, 0.21, 0.4, 0.5, 0.7, 0.9, 1])
    return select_threshold(rows, data_role="threshold_selection", max_fpr=max_fpr, minimum_recall=minimum_recall)
