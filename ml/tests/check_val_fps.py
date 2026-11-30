import os
import sys
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath("."))

df_val = pd.read_parquet("ml/data/processed/dataset_a/val_metadata.parquet")
y_val = np.load("ml/data/processed/dataset_a/y_val.npy")

from ml.src.rules import RuleEngine
rule_engine = RuleEngine()

fps = []
for idx, (query, label) in enumerate(zip(df_val["raw_query"], y_val)):
    if label == 0:
        res = rule_engine.analyze(query)
        if res.has_matches:
            matched_ids = [m.rule_id for m in res.matches]
            fps.append((idx, query.strip(), matched_ids, res.highest_severity.value))

print(f"Total benign validation queries: {(y_val == 0).sum()}")
print(f"Total benign queries matched by rules: {len(fps)}")
for idx, q, rids, sev in fps[:15]:
    print(f"\n[{sev}] Rules {rids}:")
    print(f"  {repr(q)}")
