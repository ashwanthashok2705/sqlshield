"""Select a bounded reproducible supervised corpus from a verified public CSV.

Never executes SQL from the dataset. Publisher labels are retained; contradictory
texts are excluded. The published unsupervised split is deliberately not reused as
a supervised protocol; template/canonical grouping is enforced by the trainer.
"""

import csv
import hashlib
import heapq
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LIMIT = 160


def main():
    source = ROOT / "superviz26_d_d.csv"
    manifest = json.loads((ROOT / "superviz26_source_manifest.json").read_text())
    assert source.stat().st_size == manifest["bytes"]
    assert hashlib.sha256(source.read_bytes()).hexdigest() == manifest["sha256"]
    buckets = {}
    seen = set()
    counts = Counter()
    with source.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            counts["rows_seen"] += 1
            text = row["full_query"]
            if (
                row["label"] not in {"0", "1"}
                or not row["query_template_id"]
                or not text.strip()
                or len(text) > 4096
                or "\x00" in text
            ):
                counts["excluded_invalid_or_oversized"] += 1
                continue
            label = int(row["label"])
            canonical = " ".join(text.split()).casefold()
            identity = hashlib.sha256(canonical.encode()).hexdigest()
            unique = (identity, label)
            if unique in seen:
                counts["duplicates_skipped"] += 1
                continue
            seen.add(unique)
            key = (row["query_template_id"], label)
            value = int(identity, 16)
            item = {
                "text": text,
                "label": label,
                "group": "publisher_template_" + key[0],
                "publisher_template": True,
                "source_file": "Zenodo 19627322/d-d.csv",
                "original_split": row["split"],
                "identity": identity,
            }
            heap = buckets.setdefault(key, [])
            if len(heap) < LIMIT:
                heapq.heappush(heap, (-value, identity, item))
            elif value < -heap[0][0]:
                heapq.heapreplace(heap, (-value, identity, item))
    rows = [entry[2] for key in sorted(buckets) for entry in sorted(buckets[key])]
    labels = {}
    for identity, label in seen:
        labels.setdefault(identity, set()).add(label)
    conflicts = {identity for identity, values in labels.items() if len(values) > 1}
    rows = [row for row in rows if row["identity"] not in conflicts]
    output = ROOT / "qualified_superviz26_cases.json"
    output.write_text(json.dumps(rows, ensure_ascii=True), encoding="utf-8")
    result = {
        "source": manifest,
        "counts": dict(counts),
        "selected": len(rows),
        "selected_labels": dict(Counter(row["label"] for row in rows)),
        "publisher_templates": len({row["group"] for row in rows}),
        "contradictory_texts_excluded": len(conflicts),
        "limit_per_template_class": LIMIT,
        "qualified_corpus_sha256": hashlib.sha256(output.read_bytes()).hexdigest(),
        "protocol": "Derived supervised protocol; family-disjoint train/validation/test; not publisher's benign-only unsupervised protocol",
        "label_limitations": "Publisher-generated sqlmap labels may retain noise; no ground-truth certainty beyond published annotations is claimed.",
    }
    (ROOT / "corpus_qualification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k != "source"}))


if __name__ == "__main__":
    main()
