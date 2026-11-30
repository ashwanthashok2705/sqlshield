import os
import sys
import numpy as np
import pandas as pd
import scipy.sparse as sp
import joblib

sys.path.insert(0, os.path.abspath("."))

from ml.src.config import default_config

# Load validation data
val_meta_path = os.path.join(default_config.dataset_a_processed_dir, "val_metadata.parquet")
y_val_path = os.path.join(default_config.dataset_a_processed_dir, "y_val.npy")

df_val = pd.read_parquet(val_meta_path)
y_val = np.load(y_val_path)

model_path = os.path.join(default_config.artifacts_dir, "models", "champion_model.joblib")
X_val_path = os.path.join(default_config.dataset_a_processed_dir, "X_val.npz")

model = joblib.load(model_path)
X_val = sp.load_npz(X_val_path)

ml_probs = model.predict_proba(X_val)[:, 1]

from ml.src.rules import RuleEngine
rule_engine = RuleEngine()

rule_scores = []
override_flags = []

override_rules = {"RULE-SQLI-002", "RULE-SQLI-004", "RULE-SQLI-005", "RULE-SQLI-008", "RULE-SQLI-009", "RULE-SQLI-010", "RULE-SQLI-011"}

for query in df_val["raw_query"]:
    res = rule_engine.analyze(query)
    has_ovr = any(m.rule_id in override_rules and m.confidence >= 0.90 for m in res.matches)
    override_flags.append(has_ovr)
    if res.has_matches:
        sev_str = res.highest_severity.value if res.highest_severity else None
        max_conf = max((m.confidence for m in res.matches), default=0.0)
        sev_pts = {"CRITICAL": 100.0, "HIGH": 80.0, "MEDIUM": 50.0, "LOW": 25.0, "INFO": 10.0}.get(sev_str, 0.0)
        rule_scores.append(sev_pts * max_conf)
    else:
        rule_scores.append(0.0)

rule_scores = np.array(rule_scores)
override_flags = np.array(override_flags)

def eval_preds(preds, y_true):
    tp = np.sum((preds == 1) & (y_true == 1))
    fp = np.sum((preds == 1) & (y_true == 0))
    tn = np.sum((preds == 0) & (y_true == 0))
    fn = np.sum((preds == 0) & (y_true == 1))
    acc = (tp + tn) / len(y_true)
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    return acc, prec, rec, f1, fpr, fp, fn

print("=== Fusion Strategy Comparison on Dataset A Validation ===")

# Strategy 1: Linear weighted blend
s1 = 0.50 * (ml_probs * 100.0) + 0.50 * rule_scores
acc, prec, rec, f1, fpr, fp, fn = eval_preds((s1 >= 50.0) | override_flags, y_val)
print(f"Strategy 1 (Linear 50/50, Th=50): Acc={acc*100:.2f}%, Prec={prec*100:.2f}%, Rec={rec*100:.2f}%, F1={f1*100:.2f}%, FPR={fpr*100:.4f}% (FP={fp}, FN={fn})")

# Strategy 2: Priority-Aware Fusion:
# Score = max(ML_score, Rule_score) with synergy when both agree
s2 = np.maximum(ml_probs * 100.0, rule_scores)
acc, prec, rec, f1, fpr, fp, fn = eval_preds((s2 >= 70.0) | override_flags, y_val)
print(f"Strategy 2 (Priority Max, Th=70): Acc={acc*100:.2f}%, Prec={prec*100:.2f}%, Rec={rec*100:.2f}%, F1={f1*100:.2f}%, FPR={fpr*100:.4f}% (FP={fp}, FN={fn})")

# Strategy 3: Dynamic Weighted Blend with Support Boost:
# Base = 0.60 * ML + 0.40 * Rule, but when ML prob >= 0.21, ML score is fully represented
ml_pts = np.where(ml_probs >= 0.21, 50.0 + (ml_probs - 0.21) / 0.79 * 50.0, ml_probs * (50.0 / 0.21))
s3 = 0.55 * ml_pts + 0.45 * rule_scores
acc, prec, rec, f1, fpr, fp, fn = eval_preds((s3 >= 70.0) | override_flags, y_val)
print(f"Strategy 3 (Calibrated Threshold Blend, Th=70): Acc={acc*100:.2f}%, Prec={prec*100:.2f}%, Rec={rec*100:.2f}%, F1={f1*100:.2f}%, FPR={fpr*100:.4f}% (FP={fp}, FN={fn})")

# Strategy 4: Probabilistic Noisy-OR Fusion:
# Risk = 1 - (1 - P_ml) * (1 - RuleScore/100)
# Scaled to 100
s4 = (1.0 - (1.0 - ml_probs) * (1.0 - (rule_scores / 100.0))) * 100.0
acc, prec, rec, f1, fpr, fp, fn = eval_preds((s4 >= 70.0) | override_flags, y_val)
print(f"Strategy 4 (Noisy-OR, Th=70): Acc={acc*100:.2f}%, Prec={prec*100:.2f}%, Rec={rec*100:.2f}%, F1={f1*100:.2f}%, FPR={fpr*100:.4f}% (FP={fp}, FN={fn})")
