> Publication context: this document describes its historical design/tooling scope. Current replacement-model results and accepted project status are in the root README and public completion summaries. Private evidence is not distributed.

# Artifact-free SQLShield evaluation

This package audits local data and evaluates deterministic source rules or fixture
predictors without starting the application, connecting to a database, downloading
data, fitting models or loading serialized artifacts. **Real SVM, Isolation Forest
and full-hybrid metrics remain NOT MEASURED.** Fixture numbers are tooling checks,
not production accuracy. See Phase 13 report (private/historical reference not distributed).

## Safe reproduction

From repository root using installed dependencies:

```powershell
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$evalTemp = Join-Path ([IO.Path]::GetTempPath()) ('sqlshield-p13-tests-' + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $evalTemp) { throw 'Refuse existing temporary directory' }
& .\.venv\Scripts\python.exe -B -m pytest -c evaluation_tests/pytest.ini --confcutdir=evaluation_tests evaluation_tests --basetemp=$evalTemp -q
```

The new tests have their own config/collection guard, outside legacy `ml/tests`.
The guard blocks artifacts, arrays, database/network/subprocess/migration access
before collection and permits only the reviewed source-only rule package.
Do not use the legacy artifact opt-in flag to run these tests.

For a new artifact-free report, choose a **fresh output directory**:

```powershell
& .\.venv\Scripts\python.exe -B -m ml.evaluation --output ml/evaluation/results/my_fresh_run --source-rules
```

For the complete local dataset audit, data-only Parquet metadata inspection and
raw artifact-byte fingerprints used in this phase:

```powershell
& .\.venv\Scripts\python.exe -B -m ml.evaluation --output ml/evaluation/results/my_fresh_full_audit --audit-repository --parquet-metadata --source-rules --fingerprints
```

`--audit-repository` reads bounded local CSV/HTTP text only. `--parquet-metadata`
additionally reads the existing train/validation/test **dataset metadata** using
already-installed PyArrow; it reads no NPZ/NPY arrays or model objects. This is an
explicit data-inspection operation, not model deserialization. PyArrow is optional
and not installed automatically. Omit this flag if unavailable. `--fingerprints`
streams artifact bytes through SHA-256 without importing their model classes.
None of these switches grants trust or authorizes loading. No real-model/training
option exists in the CLI. Errors are fixed/sanitized and never trigger fallback.

Outputs are evaluation.json and evaluation.md. Output must be a new directory
inside `ml/evaluation/results`; links, unrelated paths and overwrites are refused.
The authoritative measured output for this task is `results/phase13_verified_20261117/`.
`results/phase13_20261117/` and `results/phase13_final_20261117/` retain preliminary
development evidence (first unspecified DBMS, then explicit profiles before the
rule-failure probe refinement). These are not independent trials or a model
improvement comparison.

## Modules and API

| Module | Responsibility |
|---|---|
| data.py | Strict bounded CSV loader, hashes, quality audit, exact/normalized/template overlap, group-union deterministic splitting |
| curation.py | Non-mutating conflict quarantine/dedup proposal; selection-vs-final-test exclusion guard |
| metrics.py | Binary confusion/metrics, tied-score ROC-AUC/AP, Wilson intervals, calibration bins/Brier/ECE, threshold sweep/selection |
| adapters.py | Caller-owned SVM/rules/anomaly/hybrid component protocols, safe failures and real-object approval gate |
| corpus.py + corpus/security_cases.jsonl | 40 justified seed cases and 15 controlled case/whitespace/encoding variants; constant fixtures and paired robustness counts |
| runner.py | Component comparisons, bounded pseudonymous FP/FN records, per-rule statistics, decision/enforcement counts, ranking/calibration interpretation |
| repository.py | Local A/B/C/D inspection, stored Parquet split overlap and normalization consistency |
| provenance.py | Strict local eight-artifact identity-manifest format; cannot promote trust |
| reporting.py / __main__.py | Explicit fixture/source-vs-real separation, JSON/Markdown output, source snapshots and safe CLI |

Imports do not initialize a pipeline, singleton or production app. `source_rules()`
is the explicit source-only execution entry point. Do not import preprocessing or
hybrid package initializers to obtain metrics: their dependency chains include
model loaders and directory-creating default configuration.

Programmatic metrics examples:

```python
from ml.evaluation.metrics import calibration, classification, threshold_sweep

metrics = classification([0, 0, 1, 1], [0, 1, 0, 1], [0.1, 0.4, 0.35, 0.8])
reliability = calibration([0, 0, 1, 1], [0.1, 0.4, 0.35, 0.8], bins=2)
descriptive = threshold_sweep([0, 1], [0.1, 0.8], [0.21, 0.4, 0.7])
```

Only label **1 = SQL injection**, **0 = benign** is accepted; booleans, missing,
string and other labels do not silently become benign. Inputs must align and
scores must be finite/in range. Undefined precision/recall/rates/F1 denominators
produce null with a reason. Empty data does not become perfect accuracy. ROC-AUC
and PR-AUC are null unless both classes and aligned ranking scores exist. PR-AUC
here explicitly means noninterpolated **average precision**, with ties grouped.
Calibration uses only component-reported ML probabilities, never anomaly scores
or risk-as-probability. Single-class Brier/ECE remain descriptive, not discrimination.

Macro F1 averages defined per-class F1 values only when both are defined; otherwise
null. Weighted F1 uses true support (absent-class support zero). Balanced accuracy
requires sensitivity and specificity. Wilson intervals are conditional binomial
summaries; duplicated/template-related/synthetic cases violate independence, so
do not interpret these as production uncertainty intervals.

## Data quality and leakage

CSV parsing records malformed rows, bad/missing labels, encoding failures and
budgets. Evaluation refuses incomplete data, loader exclusions, exact label
conflicts and invalid labels. Component failures remain visible in attempted,
classified and failed counts; valid-only metrics are explicitly named. No failure
is replaced with a benign prediction. Diagnostic records are limited to 100 and
contain generated sample IDs, labels, numeric scores, known categories and rule
IDs, never raw input or exception text.

Exact, audit-normalized, template and provided-group checks cover every split pair.
The audit normalization uses bounded URL decoding, NFC, case folding, whitespace
and optional literal masking. **It is not production feature preprocessing or a
semantic SQL equivalence proof.** It can overgroup different meanings and miss
other variants. Potential template overlaps require review rather than an automatic
claim of proven train/test contamination.

`split_groups` unions all observed exact/normalized/template/provided-group links
and greedily approximates class proportions in train/calibration/threshold-selection/
final-test ratios 55/15/15/15 with seed 42. It is deterministic and input-order
independent. Large groups can prevent exact stratification or leave small folds
underpowered. Inspect actual fold counts/classes; no existing stored split is changed.

`propose_curation` quarantines invalid labels, empty inputs and entire conflicting
exact groups; it does not majority-relabel. It proposes exact deduplication without
mutating original data. It does not discard difficult encodings or adversarial
examples to inflate a score. Plans include source row/exclusion counts and are
not automatically applied to train or held-out data.

`select_threshold` refuses train/calibration/final-test selection, honors explicit
FPR/recall/cost constraints and returns no candidate when infeasible. The stronger
`candidate_on_protected_selection` requires a nonempty two-class protected final
test and rejects file/exact/normalized/template/provided-group overlap first.
Threshold sweeps may describe behavior; they do not authorize production changes.
The CLI recommends no threshold because no trusted real-model baseline exists.

## Component and backend semantics

* SVMAdapter delegates raw text to an existing caller-owned MLModelAdapter.predict.
  That adapter's fitted production pipeline/process_single is used unchanged;
  no alternate normalization or fitting happens here. Future approved evaluation
  must verify that genuine calibrated predict_proba and the expected classes/
  feature order are present; the legacy model adapter has a hard-label fallback.
* RulesAdapter uses actual RuleEngine.analyze, counting any rule hit as a **rule
  classification proxy**, not proof of attack intent. Per-rule precision, overlap
  and benign triggers are reported. Explicit ANY matches the gateway's request;
  unspecified DBMS evaluates all dialect rules. Source currently treats them
  differently, so the CLI reports both named profiles and never silently equates them.
  The source-only factory wraps individual rules to observe exceptions that the
  production engine otherwise swallows; a failed rule becomes an unavailable
  evaluation result, not a benign label. Rules and production behavior are not
  modified. Adapters/probes are sequential; use separate instances per worker.
* AnomalyAdapter reports anomaly flags/distributions and ranking scores, not
  calibrated malicious probabilities or enforcement decisions. Observation-only
  production weight remains zero; no inference/scoring code was changed.
* HybridAdapter consumes the caller-owned engine result and keeps risk, ML
  probability, health, rules and decision separate. Binary hybrid classification
  exists only with an explicit **analysis-only** risk threshold. Without it,
  classification is not measured. Its ROC ranking uses risk; calibration uses ML
  probability. BLOCK/REVIEW are enforcement observations, not truth labels.

The CLI's SVM/anomaly/hybrid fixtures are constant values independent of truth
labels and clearly tagged FIXTURE. They verify arithmetic/contracts only. Source
rules are tagged SOURCE_RULES and measured only on the synthetic corpus. All real
SVM/anomaly/full-hybrid fields are hard-coded NOT_MEASURED in this report mode;
the builder refuses to promote injected real results into an artifact-free report.

For future already-loaded real components, the adapters support TRUSTED_REAL
identity only with an ESTABLISHED external trust status and a caller-provided
RealEvaluationPermission referencing independently verified provenance and actual
approval. These reference strings do not establish trust or grant authorization.
There is no loader in this framework and no CLI option to create that permission.
An authorized external driver must own loading, environment isolation and evidence.
In particular, a production MLModelAdapter constructor loads artifacts immediately;
do not construct it before that separate approval. A later permission record cannot
undo constructor side effects or establish provenance.

## Provenance and future clean training/export

The optional manifest records exactly eight artifact names/SHA-256 values,
expected source model types/dimensions, null unknown training code/data/library
versions/export timestamp and current inspected environment versions separately.
Shapes are not deserialized/verified. Local status remains NOT_ESTABLISHED and
loading_approved false; schema validation rejects promotion or extra fields.
Hashes, filenames and internal metadata agreement are not independent attestations.

Before any future training/export or real-model evaluation:

1. Obtain separate approval and trusted dataset/artifact origin records. Reconcile
   Dataset D's local checksum mismatch against its acquisition record, without
   rewriting that record to hide the discrepancy.
2. Freeze source, exact dependencies, raw data/split/group hashes and label context.
   Resolve exact conflicts; review heuristic family overlaps and invalid encodings.
3. Reserve an untouched, representative two-class final test. Keep related families
   across all partitions disjoint; audit external benchmark overlap separately.
4. Fit preprocessing only on training data; use nested/group-aware fitting where
   calibration folds require isolation. Use separate calibration/selection data;
   never tune on the final test or this public regression corpus.
5. Produce candidate artifacts only in an isolated candidate directory. Record a
   trusted export manifest, dimensions, classes, calibration mode, versions, source,
   data identities, time and authenticated build evidence. Do not replace defaults.
6. Compare a frozen approved baseline and candidate on identical protocols, including
   category recall, operational FPR, constraints, calibration, API/gateway/SHAP
   compatibility, latency and failed-component behavior. Predeclare acceptance
   criteria and retain the prior hashes/config for rollback.
7. Adoption, thresholds, replacing artifacts, runtime loading and deployment each
   require the applicable approval. No such activity occurred in this phase.

Legacy evaluation/training modules are historical and not the new safe entry
point. Their single-class AUC defaults, permissive label conversion, unused recall
constraint and threshold fallback need migration before a future approved training
run. This phase implements correct new tools without silently changing production
models or consumers of those legacy dataclasses.
