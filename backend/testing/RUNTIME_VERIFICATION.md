# Phase 11.5 runtime admission helpers

Phase 12 source layout: include `sqlshield_gateway/` in the reviewed snapshot.
The backend's wire-schema compatibility imports and the demo now require it.
This copy requirement does not authorize model loading or any runtime operation.

No runtime authorization has been received. `runtime_plan.py` only hashes files,
validates supplied values and returns argument lists. It contains no subprocess,
database, HTTP, model loader or application import. Passing its checks is neither
artifact provenance nor permission to execute the returned commands.

After independent provenance evidence and explicit runtime approval, use the
startup order in `PHASE11_5_PREFLIGHT.md` sections 11–15 with its section 19 gates:

1. Validate the selected Docker context endpoint with `require_local_context`.
   Check existing local image and free ports; never pull or substitute a target.
2. Create a fresh private snapshot outside OneDrive, reject links and copy only
   reviewed source/static files and the eight `ARTIFACTS`. Re-hash both source
   and snapshot using `verify_artifact_identity(root, approved_hash_mapping)`.
   The mapping must come from an independently trusted record or accountable
   owner attestation. The local fingerprint report alone cannot authorize loading.
3. Instantiate `RuntimePlan(run_id)` with a fresh twelve-hex ID. Provision fresh
   credentials privately and call `admit_environment(os.environ)` before any
   connection, migration, or startup. The settings validator remains responsible
   for credential strength. No `.env` or existing application environment is copied.
4. Use `network_command()` and `postgres_command()` argument arrays. They create
   only a uniquely labelled internal network and PostgreSQL 16 Alpine container,
   tmpfs data, loopback 55432, no volume arguments, no image pull. Keep Docker
   output private. A missing local engine/image or conflicting port means stop.
5. Capture Docker inspect JSON privately. Check network name/label/internal/empty
   state before attaching the new container; `network_cleanup(info)` validates
   that state and returns (but does not execute) a cleanup command. Then require
   `admit_container(info)` before connecting. It checks loopback ports, tmpfs,
   labels, name, network, no bind/volume mounts and healthy state. Inspect output
   formats are runtime-unverified: stop on mismatch, do not loosen the checks.
6. Perform the explicit database/user identity query, then migrate that database
   only. Migration commands are separate from startup. Start one backend worker
   on 127.0.0.1:18011 and the counted memory-only demo on 127.0.0.1:18012. Confirm
   captured PID/start-time/executable/listener ownership before HTTP probes.
7. Require readiness and valid per-query health. Readiness probes omit service
   headers; detection supplies only the fresh service key. Keep HTTP tests
   sequential. Observe actual decisions; do not force ALLOW. Verify independent
   catalog counter delta one for healthy ALLOW/MONITOR and zero for all denials,
   REVIEW, degradation and failures. Use isolated tests for synthetic malformed
   responses/timeouts; extra runtime fault servers/TLS/replicas are excluded.
8. Stop only captured process identities. After fresh inspection,
   `container_cleanup(info)` and then `network_cleanup(info)` return only owned
   resource cleanup commands. Neither function executes them. No volume removal,
   prune, migration downgrade or recursive filesystem deletion is permitted.
   Retain private evidence; retire temporary keys by closing the dedicated shell.

These helpers cannot make a compromised Docker daemon, unsafe Python pickle,
concurrent operator changes, or a time-of-check/time-of-use race safe. Keep the
run exclusive, recheck identity immediately before each operation, and never
infer ownership merely from an occupied port or a previously successful check.

No existing database, volume or production configuration is a target. Existing
Compose files and the migration-running application image must not be used.
