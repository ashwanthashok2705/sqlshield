# Publication safety review

Reviewed30 November2026. This is a source-publication review, not a new application acceptance phase or a production security approval.

## Snapshot boundaries

The running SQLShield environment, accounts, database and production resources were not changed. Local originals of the complete acceptance reports, environment files and runtime workspaces remain on the author's computer. Git was initially absent from the project; publication stages a separately reviewed source snapshot into a new initial history. The live working directory can intentionally differ from the safe committed versions. **Do not blindly `git add .` from the retained runtime directory for a later release.**

Public versions of `backend/app/core/config.py` omit embedded development password/signing/IP/database defaults (empty defaults require private configuration for useful operation), `backend/alembic.ini` omits its unused credential-bearing fallback URL, and one IP-hashing fixture substitutes a noncredential test marker for a historical default. The original runtime source was not edited. Auth/RBAC, inference, thresholds, gateway enforcement and real credentials were not changed. These configuration sanitizations are not a remediation of an existing deployment.

The three completion reports are explicitly labeled public summaries rather than the complete private execution logs. The educational guide removes links to undistributed private evidence and identifies that distinction. Historical plans retain their original context with a current-evidence banner.

## Review performed before staging

- Explicit source/test/configuration/documentation allowlist; exclude private/generated/model/data binaries.
- Exact-value comparison against the local private environment, embedded historical defaults and the five existing synthetic UAT passwords, with no secret values printed or saved in the report.
- JWT/provider-token/private-key, credential-bearing URL, personal machine-path and private-address pattern review. Remaining database URI/password and IP-like literals in tests are deliberate non-live parser/hash/policy/mock fixtures, not application credentials or infrastructure endpoints. They were reviewed separately from runtime configuration.
- Parse every published Python file as source, without importing application code, deserializing models or executing training/tests.
- Review all proposed file sizes and GitHub's regular-Git size policy; no file reaches50MiB.
- Inspect all nine chosen actual PNG screenshots for visible passwords/tokens/sensitive production content; their displayed identities are synthetic.
- Check local Markdown/image references; unavailable private evidence is identified rather than linked as public proof.
- Keep dependency/license notices and source attribution; assign no project-wide license and configure no LFS/paid storage.

No dedicated gitleaks/trufflehog executable was present. The review used scoped pattern scanning plus exact private-secret matching and manual review; this is not a guarantee against every possible secret encoding or a third-party security certification. Commit/staged-byte review must also pass before push.

## Excluded material

Real `.env`/local credentials, private UAT login handoffs, signing/service credentials, private keys/certificates, dumps/SQLite databases/volumes, `.venv`, `node_modules`, caches/builds/logs, all raw/processed downloaded datasets, all original/selected serialized models/arrays, executed notebooks, private `scratch` operations/receipts and unreviewed screenshots. Exclusion does not delete local files.

Public metadata retains source/artifact integrity hashes and aggregate results, not credentials. The selected replacement metadata describes a1,749-query test with **20.28% FPR**. Model binaries/data are acquired separately under reviewed rights/trust; see [artifact decisions](MODEL_ARTIFACTS.md).

## Limits retained

Academic scope COMPLETE; demonstration READY only in the verified environment; production NO-GO; general clean-host provisioning UNVERIFIED. Historical deployment security blockers, false positives/permitted attacks, process-window telemetry and tmpfs limitations remain. Presence of a workflow is not a passing GitHub Actions result. No regression campaign was repeated for publication.
