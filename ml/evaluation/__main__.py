"""Safe CLI: only explicit read-only datasets, fixtures and source-only rules."""

import argparse
import itertools
import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from ml.evaluation.adapters import source_rules
from ml.evaluation.corpus import fixtures, load_corpus, robustness
from ml.evaluation.data import audit, overlap, sha256_file, split_groups
from ml.evaluation.provenance import manifest, validate_manifest
from ml.evaluation.reporting import build_report, write_report
from ml.evaluation.repository import audit_repository
from ml.evaluation.runner import evaluate

ROOT = Path(__file__).resolve().parents[2]


def run(
    output: Path, *, repository: bool = False, parquet: bool = False, fingerprints: bool = False, rules: bool = False
) -> dict:
    corpus, variants = load_corpus(ROOT / "ml/evaluation/corpus/security_cases.jsonl")
    adapters = fixtures()
    if rules:
        adapters.extend([source_rules(dbms_context="ANY"), source_rules(dbms_context=None)])
    partitions = split_groups(corpus.samples)
    split_summary = {
        role: {"count": len(rows), "class_balance": dict(Counter(str(s.label) for s in rows))}
        for role, rows in partitions.items()
    }
    split_summary["overlap"] = {
        a + "_vs_" + b: overlap(partitions[a], partitions[b]) for a, b in itertools.combinations(partitions, 2)
    }
    fingerprint_manifest = manifest(ROOT) if fingerprints else None
    if fingerprint_manifest:
        validate_manifest(fingerprint_manifest)
    report = build_report(
        evaluated_at=datetime.now(UTC).isoformat(),
        dataset_audit=audit(corpus),
        components=[evaluate(corpus, adapter) for adapter in adapters],
        robustness={adapter.identity.name: robustness(corpus, variants, adapter) for adapter in adapters},
        split_summary=split_summary,
        repository_audit=audit_repository(ROOT, include_parquet=parquet) if repository else None,
        artifact_manifest=fingerprint_manifest,
    )
    report["source_snapshot_not_training_revision"] = {
        str(p.relative_to(ROOT)).replace("\\", "/"): sha256_file(p) for p in sorted((ROOT / "ml/src").rglob("*.py"))
    }
    report["source_snapshot_not_training_revision"].update(
        {
            str(p.relative_to(ROOT)).replace("\\", "/"): sha256_file(p)
            for p in sorted((ROOT / "ml/evaluation").glob("*.py"))
        }
    )
    write_report(output, report, allowed_root=ROOT / "ml/evaluation/results")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Artifact-free offline SQLShield evaluation; no loader or training command."
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--audit-repository", action="store_true")
    parser.add_argument(
        "--parquet-metadata",
        action="store_true",
        help="Explicit data-only PyArrow metadata inspection; no arrays/models",
    )
    parser.add_argument("--fingerprints", action="store_true", help="Hash artifact bytes only; never deserialize")
    parser.add_argument(
        "--source-rules", action="store_true", help="Run source-only RuleEngine on controlled synthetic inputs"
    )
    args = parser.parse_args()
    if args.parquet_metadata and not args.audit_repository:
        parser.error("Parquet audit requires --audit-repository.")
    try:
        report = run(
            args.output,
            repository=args.audit_repository,
            parquet=args.parquet_metadata,
            fingerprints=args.fingerprints,
            rules=args.source_rules,
        )
    except Exception:
        raise SystemExit(
            "Offline evaluation failed; no model loading, fallback, overwrite or threshold change is permitted."
        ) from None
    print(
        json.dumps(
            {
                "status": "COMPLETED_ARTIFACT_FREE",
                "controlled_samples": report["dataset"]["parsed_samples"],
                "components": len(report["components"]),
                "real_model_metrics": "NOT_MEASURED",
            }
        )
    )


if __name__ == "__main__":
    main()
