# Dataset and model distribution decisions

## Included

Reviewed source preprocessing/training code, the selected replacement manifest, source/corpus qualification metadata and aggregate held-out evaluation. These small records establish the recorded protocol and measurements without distributing private runtime or executable serialized artifacts. Public copies are under `ml/reproducibility/`.

## Excluded and preserved locally

| Material | Decision and reason |
|---|---|
| Historical `ml/data/raw` and `processed` | Excluded: mixed licenses/provenance, potentially restricted research data and large generated matrices |
| Original `ml/artifacts` exports | Excluded: selected trust lineage was not established; never deserialize merely to inspect |
| Qualified replacement binary package | Excluded from initial Git publication; retain selected manifest, require authorized distribution and integrity/dependency review |
| Downloaded Superviz 26 CSV | Excluded even though recorded publisher license permits attributed reuse; acquire directly from publisher with attribution rather than duplicating 227MB in Git |
| Qualified sampled rows | Excluded: do not redistribute raw input corpus in this initial source release |
| Notebook outputs, local reports/logs/receipts | Excluded: unnecessary binaries, historical confusion and possible private paths/state |
| UAT account files, DB images/dumps, bridge/relay private state | Excluded: credentials and operational material, not a clean-host installer |

The local inventory found historical raw/processed data totaling about 304.7MB, original artifacts about 6.2MB, and the source CSV 227,017,688 bytes in the private qualification workspace. Exact selected export sizes are recorded in the publication review inventory; none is uploaded. Large processed matrices approach/exceed GitHub's 50MiB warning threshold. GitHub blocks regular Git files over 100MiB. No LFS or paid storage has been configured.

## Supported acquisition / reproducibility path

1. Read [dataset attribution](../THIRD_PARTY_NOTICES.md) and the versioned [publisher record](https://doi.org/10.5281/zenodo.19627322).
2. Acquire `d-d.csv` directly under its terms. Validate full-file bytes/checksums against `ml/reproducibility/superviz26_source_manifest.json`; no model deserialization is required for hashing.
3. Review `ml/reproducibility/prepare_supervised_corpus.py` and its companion corpus receipt. It expects the CSV and manifest beside it, excludes invalid/oversized/contradictory rows and uses deterministic caps. The retained selection has 8,743 records.
4. Study `ml/reproducibility/train_replacement.py`: training 6295, validation 699, test 1749; seed 16523, train-only grouped calibration, fixed.21 threshold, benign-only IF and 150-row training SHAP background. It was designed for controlled `/app`/tmpfs container paths, not a turnkey host command. Running it is an explicit training operation, **not** a prerequisite silently performed by installation.
5. Prefer an authorized handoff of the already qualified package when reproducing the demonstration. Verify a trusted manifest's identity, each file hash and exact dependency versions **before loading**. Repository metadata alone does not turn an arbitrary joblib file into trusted code.

The five artifact roles are supervised model, fitted preprocessing pipeline, engineered feature extractor, Isolation Forest and SHAP background; supporting metadata must accompany them. Put approved files at paths in README. No unknown artifact or original historical export is substituted automatically.

Recorded versions: NumPy 2.5.4, SciPy 1.18.1, scikit-learn 1.9.1, joblib 1.6.0, SHAP 0.54.1, pandas 3.1.1. These are selected runtime-manifest values, not proof that installing broad backend ranges on another host reproduces them. Numeric repeat results were reproduced; incidental pickle bytes differed. Clean-host provisioning and bit-identical export reproducibility remain unverified.

## Current results, not historical claims

Held-out SVM accuracy 90.62%, recall 99.58%, FPR**20.28%**. Hybrid deny accuracy 90.39%, FPR**20.28%**, eight attack-labeled permitted cases. IF is observation-only. See `ml/reproducibility/selected/runtime_heldout_evaluation.json` and the learning guide. This is a labeled qualification sample, not production-population accuracy or a deployment approval.
