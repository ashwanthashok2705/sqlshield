"""Script to compute and generate global SHAP explainability artifacts (Phase 7).

Extracts global feature importances, generates summary plot, and exports representative
individual query explanations into ml/artifacts/explainability/.
"""

import json
import os
import sys
import time

sys.path.insert(0, os.path.abspath("."))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import scipy.sparse

from ml.src.config import default_config
from ml.src.explainability.shap_config import SHAPConfig
from ml.src.explainability.shap_explainer import SQLShieldSHAPExplainer


def generate_artifacts() -> None:
    print("=" * 80)
    print("SQLShield Phase 7: Generating SHAP Explainability Artifacts")
    print("=" * 80)

    config = SHAPConfig()
    os.makedirs(config.explainability_dir, exist_ok=True)

    explainer = SQLShieldSHAPExplainer(config=config)
    if not explainer.is_available:
        print(f"Error initializing SHAP explainer: {explainer._init_error}")
        return

    print("SHAP explainer initialized successfully.")

    # 1. Load a representative sample from Dataset A Validation partition (N=500)
    val_x_path = os.path.join(default_config.processed_dir, "dataset_a", "X_val.npz")
    val_y_path = os.path.join(default_config.processed_dir, "dataset_a", "y_val.npy")

    X_val = scipy.sparse.load_npz(val_x_path)
    y_val = np.load(val_y_path)

    # Stratified sample of 500 queries
    np.random.seed(config.random_state)
    n_sample = 500
    idx_0 = np.random.choice(np.where(y_val == 0)[0], size=n_sample // 2, replace=False)
    idx_1 = np.random.choice(np.where(y_val == 1)[0], size=n_sample // 2, replace=False)
    sample_indices = np.sort(np.concatenate([idx_0, idx_1]))
    X_sample = X_val[sample_indices]
    y_sample = y_val[sample_indices]

    print(f"Computing SHAP values for {n_sample} representative validation queries...")
    t0 = time.perf_counter()
    shap_output = explainer.explainer(X_sample)
    shap_mat = shap_output.values  # shape: (500, 15052)
    elapsed = time.perf_counter() - t0
    print(f"Computed SHAP values in {elapsed:.2f} seconds ({elapsed*1000/n_sample:.2f} ms/query).")

    # 2. Global Feature Importance Metrics
    # Mean absolute SHAP value per feature
    mean_abs_shap = np.mean(np.abs(shap_mat), axis=0)
    mean_signed_shap = np.mean(shap_mat, axis=0)
    feature_names = np.array(explainer.feature_names)

    # Top overall features
    top_overall_idx = np.argsort(mean_abs_shap)[::-1][:25]
    top_overall = [
        {
            "rank": int(rank + 1),
            "feature_name": str(feature_names[i]),
            "mean_abs_shap": float(round(mean_abs_shap[i], 6)),
            "mean_signed_shap": float(round(mean_signed_shap[i], 6)),
            "feature_type": "engineered_numerical" if i >= (len(feature_names) - 52) else (
                "char_tfidf" if str(feature_names[i]).startswith("c_") else "word_tfidf"
            ),
        }
        for rank, i in enumerate(top_overall_idx)
    ]

    # Top features pushing towards malicious (highest positive mean signed SHAP)
    top_malicious_idx = np.argsort(mean_signed_shap)[::-1][:20]
    top_malicious = [
        {
            "rank": int(rank + 1),
            "feature_name": str(feature_names[i]),
            "mean_signed_shap": float(round(mean_signed_shap[i], 6)),
            "mean_abs_shap": float(round(mean_abs_shap[i], 6)),
        }
        for rank, i in enumerate(top_malicious_idx)
    ]

    # Top features pushing towards benign (lowest negative mean signed SHAP)
    top_benign_idx = np.argsort(mean_signed_shap)[:20]
    top_benign = [
        {
            "rank": int(rank + 1),
            "feature_name": str(feature_names[i]),
            "mean_signed_shap": float(round(mean_signed_shap[i], 6)),
            "mean_abs_shap": float(round(mean_abs_shap[i], 6)),
        }
        for rank, i in enumerate(top_benign_idx)
    ]

    global_data = {
        "sample_size": n_sample,
        "base_value": float(round(float(shap_output.base_values[0]), 6)),
        "sampling_strategy": "Stratified random sample from validation partition (250 benign, 250 malicious)",
        "random_state": config.random_state,
        "explanation_target": "Uncalibrated ensemble linear decision margin: f_bar(x) = w_bar.T @ x + b_bar",
        "baseline_definition": "Expected value of explained decision margin over background dataset: E_bg[f_bar(x)]",
        "semantics_note": (
            "SHAP values explain additive contributions to the uncalibrated ensemble linear decision margin "
            "f_bar(x), not calibrated probability points directly. Positive SHAP values increase margin "
            "towards malicious; negative values decrease margin towards benign. Calibrated prediction probability "
            "and classification verdict remain solely determined by the Phase 4 CalibratedClassifierCV champion model."
        ),
        "top_overall_features": top_overall,
        "top_malicious_features": top_malicious,
        "top_benign_features": top_benign,
    }

    with open(config.global_importance_path, "w", encoding="utf-8") as f:
        json.dump(global_data, f, indent=2)
    print(f"Saved global importance summary to: {config.global_importance_path}")

    # 3. Generate Summary Bar Chart
    fig, ax = plt.subplots(figsize=(10, 8))
    plot_k = 15
    plot_indices = top_overall_idx[:plot_k][::-1]
    y_pos = np.arange(plot_k)
    bar_values = mean_abs_shap[plot_indices]
    bar_labels = [feature_names[i] for i in plot_indices]

    # Color bars by engineered vs tfidf
    colors = [
        "#1f77b4" if i >= (len(feature_names) - 52) else "#ff7f0e"
        for i in plot_indices
    ]

    ax.barh(y_pos, bar_values, color=colors, align="center")
    ax.set_yticks(y_pos)
    ax.set_yticklabels(bar_labels, fontsize=10)
    ax.set_xlabel("Mean |SHAP Value| (Average Impact on Model Decision Margin)", fontsize=11)
    ax.set_title(
        "SQLShield Phase 7: Top 15 Global Feature Attributions (SHAP)\n"
        "[Blue: Engineered Numerical Features | Orange: TF-IDF Features]",
        fontsize=12,
        fontweight="bold",
    )
    plt.tight_layout()
    plt.savefig(config.summary_plot_path, dpi=300)
    plt.close()
    print(f"Saved SHAP summary plot to: {config.summary_plot_path}")

    # 4. Demonstrate Individual Query Explanations
    print("\n" + "=" * 80)
    print("REPRESENTATIVE QUERY EXPLANATIONS:")
    print("=" * 80)

    test_queries = [
        ("Obvious SQL Injection", "' UNION SELECT null, username, password FROM administrators --"),
        ("Benign Database Query", "SELECT user_id, email, department FROM users WHERE department_id = 42;"),
        ("Obfuscated SQL Attack", "SELECT * FROM items WHERE id = 1 AND 1=1 /*!50000ORDER BY*/ 10;"),
    ]

    sample_explanations = []
    for label, q in test_queries:
        print(f"\n--- {label} ---")
        print(f"Query: {q}")
        res = explainer.explain_query(q)
        sample_explanations.append(res.to_dict())
        print(f"Predicted Class:    {res.predicted_class} ({'MALICIOUS' if res.predicted_class == 1 else 'BENIGN'})")
        print(f"Malicious Prob:     {res.malicious_probability:.4f}")
        print(f"Decision Margin:    {res.decision_margin:.4f}")
        print(f"Base Value:         {res.base_value:.4f}")
        print(f"Additivity Delta:   {res.additivity_delta:.2e}")
        print("Top Positive Features (Pushing Malicious):")
        for f in res.top_positive_features[:3]:
            print(f"   + {f.feature_name}: SHAP={f.shap_value:+.4f} (value={f.feature_value:.2f})")
        print("Top Negative Features (Pushing Benign):")
        for f in res.top_negative_features[:3]:
            print(f"   - {f.feature_name}: SHAP={f.shap_value:+.4f} (value={f.feature_value:.2f})")
        print(f"Narrative: {res.human_readable_explanation}")

    # Save representative outputs
    rep_path = os.path.join(config.explainability_dir, "representative_explanations.json")
    with open(rep_path, "w", encoding="utf-8") as f:
        json.dump(sample_explanations, f, indent=2)
    print(f"\nSaved representative explanation outputs to: {rep_path}")


if __name__ == "__main__":
    generate_artifacts()
