"""SQLShield Preprocessing Runner.

Orchestrates data loading, group-aware splitting, leakage verification,
pipeline fitting (on training data only), transformation of train/val/test splits,
and storage of processed matrices and serialized artifacts.
"""

import os
import sys
import json
import numpy as np
import pandas as pd
from scipy import sparse

# Ensure project root is in sys.path
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from ml.src.config import PreprocessingConfig, default_config
from ml.src.data_loader import DataLoader
from ml.src.preprocessing.group_splitter import GroupAwareSplitter
from ml.src.preprocessing.preprocessing_pipeline import SQLShieldPreprocessingPipeline


def run_phase3_preprocessing(config: PreprocessingConfig = default_config):
    """Executes Phase 3 end-to-end preprocessing."""
    print("=" * 80)
    print("SQLSHIELD PHASE 3: DATA PREPROCESSING & FEATURE ENGINEERING")
    print("=" * 80)

    loader = DataLoader(config)

    # 1. Verify Dataset A raw integrity
    print("\n[Step 1/6] Verifying Dataset A raw file integrity...")
    integrity_ok = loader.verify_dataset_a_integrity()
    print(f"  Integrity Check (SHA-256): {'PASSED' if integrity_ok else 'FAILED'}")
    assert integrity_ok, "Dataset A SHA-256 checksum mismatch! Raw data modified or missing."

    df_a = loader.load_dataset_a()
    total_samples = len(df_a)
    print(f"  Loaded Dataset A: {total_samples:,} records across {len(df_a.columns)} columns")
    print(f"  Class balance: Malicious={sum(df_a['target']==1):,} ({sum(df_a['target']==1)/total_samples*100:.1f}%), Normal={sum(df_a['target']==0):,} ({sum(df_a['target']==0)/total_samples*100:.1f}%)")

    # 2. Group Identification & Template Fingerprinting
    print("\n[Step 2/6] Generating structural template fingerprint groups...")
    splitter = GroupAwareSplitter(
        train_ratio=config.train_ratio,
        val_ratio=config.val_ratio,
        test_ratio=config.test_ratio,
        random_seed=config.random_seed,
    )

    groups_a = splitter.generate_groups_for_dataset_a(df_a["raw_query"])
    unique_groups = len(set(groups_a))
    print(f"  Identified {unique_groups:,} unique template fingerprint groups across {total_samples:,} samples")

    # 3. Group-Aware Splitting & Leakage Verification
    print("\n[Step 3/6] Performing group-aware holdout splitting (70% train / 15% val / 15% test)...")
    splits = splitter.split(
        X_df=df_a,
        y=df_a["target"].values,
        groups=groups_a,
        query_text_col="raw_query",
    )

    train_df = df_a.iloc[splits.train_idx].copy()
    val_df = df_a.iloc[splits.val_idx].copy()
    test_df = df_a.iloc[splits.test_idx].copy()

    print(f"  Train partition:      {len(train_df):,} samples ({len(train_df)/total_samples*100:.1f}%) | Groups: {splits.train_groups_count:,} | Malicious: {sum(train_df['target']==1):,} ({sum(train_df['target']==1)/len(train_df)*100:.1f}%)")
    print(f"  Validation partition: {len(val_df):,} samples ({len(val_df)/total_samples*100:.1f}%) | Groups: {splits.val_groups_count:,} | Malicious: {sum(val_df['target']==1):,} ({sum(val_df['target']==1)/len(val_df)*100:.1f}%)")
    print(f"  Test partition:       {len(test_df):,} samples ({len(test_df)/total_samples*100:.1f}%) | Groups: {splits.test_groups_count:,} | Malicious: {sum(test_df['target']==1):,} ({sum(test_df['target']==1)/len(test_df)*100:.1f}%)")

    # Automated Leakage Verification Assertions
    print("\n  Data Leakage Verification:")
    print(f"    Group Overlap Leakage:     {'NO (PASSED)' if not splits.has_group_leakage else 'DETECTED (FAILED)'}")
    print(f"    Duplicate Payload Leakage: {'NO (PASSED)' if not splits.has_duplicate_leakage else 'DETECTED (FAILED)'}")
    assert not splits.has_group_leakage, "CRITICAL ERROR: Group overlap detected between splits!"
    assert not splits.has_duplicate_leakage, "CRITICAL ERROR: Duplicate queries leaked between splits!"

    # 4. Pipeline Fitting (Training Data Only)
    print("\n[Step 4/6] Fitting preprocessing pipeline STRICTLY on training queries...")
    pipeline = SQLShieldPreprocessingPipeline(config)
    pipeline.fit(train_df["raw_query"])

    total_feats = len(pipeline.feature_names_)
    word_feats = len(pipeline.tfidf_transformer.word_feature_names_)
    char_feats = len(pipeline.tfidf_transformer.char_feature_names_)
    num_feats = len(pipeline.feature_extractor.feature_names_)

    print(f"  Fitted Feature Space: {total_feats:,} total features")
    print(f"    - Word-level TF-IDF:          {word_feats:,} features")
    print(f"    - Character-level TF-IDF:     {char_feats:,} features")
    print(f"    - Numerical & Structural:     {num_feats:,} features")

    # 5. Transform Partitions into Sparse Matrices
    print("\n[Step 5/6] Transforming train, validation, and test partitions into sparse matrices...")
    X_train_sparse = pipeline.transform(train_df["raw_query"])
    X_val_sparse = pipeline.transform(val_df["raw_query"])
    X_test_sparse = pipeline.transform(test_df["raw_query"])

    y_train = train_df["target"].values
    y_val = val_df["target"].values
    y_test = test_df["target"].values

    def calc_sparsity(mat: sparse.csr_matrix) -> float:
        return 1.0 - (mat.nnz / (mat.shape[0] * mat.shape[1]))

    print(f"  X_train: shape={X_train_sparse.shape}, non-zeros={X_train_sparse.nnz:,}, sparsity={calc_sparsity(X_train_sparse)*100:.2f}%")
    print(f"  X_val:   shape={X_val_sparse.shape}, non-zeros={X_val_sparse.nnz:,}, sparsity={calc_sparsity(X_val_sparse)*100:.2f}%")
    print(f"  X_test:  shape={X_test_sparse.shape}, non-zeros={X_test_sparse.nnz:,}, sparsity={calc_sparsity(X_test_sparse)*100:.2f}%")

    # Save Processed Data for Dataset A
    print("\n[Step 6/6] Saving processed matrices, metadata, and serialized pipeline artifacts...")
    dest_a = config.dataset_a_processed_dir
    os.makedirs(dest_a, exist_ok=True)

    sparse.save_npz(os.path.join(dest_a, "X_train.npz"), X_train_sparse)
    sparse.save_npz(os.path.join(dest_a, "X_val.npz"), X_val_sparse)
    sparse.save_npz(os.path.join(dest_a, "X_test.npz"), X_test_sparse)

    np.save(os.path.join(dest_a, "y_train.npy"), y_train)
    np.save(os.path.join(dest_a, "y_val.npy"), y_val)
    np.save(os.path.join(dest_a, "y_test.npy"), y_test)

    # Save metadata tables with template groups
    train_meta = pd.DataFrame({
        "raw_query": train_df["raw_query"].values,
        "normalized_query": [pipeline.normalizer.normalize(q).normalized_input for q in train_df["raw_query"]],
        "target": y_train,
        "group_id": groups_a[splits.train_idx],
    })
    val_meta = pd.DataFrame({
        "raw_query": val_df["raw_query"].values,
        "normalized_query": [pipeline.normalizer.normalize(q).normalized_input for q in val_df["raw_query"]],
        "target": y_val,
        "group_id": groups_a[splits.val_idx],
    })
    test_meta = pd.DataFrame({
        "raw_query": test_df["raw_query"].values,
        "normalized_query": [pipeline.normalizer.normalize(q).normalized_input for q in test_df["raw_query"]],
        "target": y_test,
        "group_id": groups_a[splits.test_idx],
    })

    train_meta.to_parquet(os.path.join(dest_a, "train_metadata.parquet"), index=False)
    val_meta.to_parquet(os.path.join(dest_a, "val_metadata.parquet"), index=False)
    test_meta.to_parquet(os.path.join(dest_a, "test_metadata.parquet"), index=False)

    split_summary = {
        "dataset": "Dataset A: Normal and Malicious SQLi",
        "total_records": total_samples,
        "train_samples": len(train_df),
        "val_samples": len(val_df),
        "test_samples": len(test_df),
        "train_groups": splits.train_groups_count,
        "val_groups": splits.val_groups_count,
        "test_groups": splits.test_groups_count,
        "feature_count": total_feats,
        "train_class_distribution": {"malicious": int(sum(y_train == 1)), "normal": int(sum(y_train == 0))},
        "val_class_distribution": {"malicious": int(sum(y_val == 1)), "normal": int(sum(y_val == 0))},
        "test_class_distribution": {"malicious": int(sum(y_test == 1)), "normal": int(sum(y_test == 0))},
        "train_sparsity": float(calc_sparsity(X_train_sparse)),
        "random_seed": config.random_seed,
    }
    with open(os.path.join(dest_a, "split_summary.json"), "w", encoding="utf-8") as f:
        json.dump(split_summary, f, indent=2)

    # 6. Process Dataset D (Supplementary Benchmark)
    print("\n  Processing Dataset D (Supplementary Benchmark)...")
    df_d = loader.load_dataset_d()
    dest_d = config.dataset_d_processed_dir
    os.makedirs(dest_d, exist_ok=True)

    X_d_sparse = pipeline.transform(df_d["raw_query"])
    y_d = df_d["target"].values
    sparse.save_npz(os.path.join(dest_d, "X_superviz25_sample.npz"), X_d_sparse)
    np.save(os.path.join(dest_d, "y_superviz25_sample.npy"), y_d)

    d_meta = pd.DataFrame({
        "raw_query": df_d["raw_query"].values,
        "target": y_d,
        "attack_technique": df_d.get("attack_technique", pd.Series(["unknown"] * len(df_d))).values,
        "tamper_method": df_d.get("tamper_method", pd.Series(["none"] * len(df_d))).values,
        "statement_type": df_d.get("statement_type", pd.Series(["unknown"] * len(df_d))).values,
        "split": df_d.get("split", pd.Series(["test"] * len(df_d))).values,
    })
    d_meta.to_parquet(os.path.join(dest_d, "metadata_superviz25_sample.parquet"), index=False)
    print(f"  Dataset D processed: shape={X_d_sparse.shape}, non-zeros={X_d_sparse.nnz:,}, sparsity={calc_sparsity(X_d_sparse)*100:.2f}%")

    # 7. Serialize Fitted Pipeline Artifacts
    print("\n  Saving pipeline artifacts to ml/artifacts/preprocessing/...")
    pipeline.save()

    print("\n" + "=" * 80)
    print("PHASE 3 PREPROCESSING COMPLETED SUCCESSFULLY!")
    print("=" * 80)


if __name__ == "__main__":
    run_phase3_preprocessing()
