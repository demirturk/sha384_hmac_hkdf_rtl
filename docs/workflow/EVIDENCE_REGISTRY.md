# Central evidence registry v1

This applies to all project managers and workers across TLS, AES-GCM, SHA-256, SHA-384, WP9 and ABI515/517/519, including SCS, ORION, CoRe, FA, DS, paper and thesis work. A shared dependency can have several owners. Existing project acceptance, historical preservation and reproduction rules continue to apply.

## At intake

1. Follow the repository read order. Inspect the relevant prior task, commit and results.
2. Use the shared local registry to look up exact paths and both dependency directions. Check scope, parameters, versions, declared producer, raw bytes where required, and the evidence stage. A worktree HEAD is a snapshot of its Git context. Uncommitted contents require separate verification.
3. Prefer a targeted metadata check. Reuse prior digests with provenance. Read large payloads only for a specific required verification. Avoid routine full walks, broad hashing or background polling.

## At handoff

1. Record the task, project, producer commit or input lock, role, reason, and exact local paths for sources, build scripts, constraints, fixtures, IP and software, donor and base designs, checkpoints, images, simulation data, failures needed for diagnosis, run logs, board measurements, results, publication inputs and verification scripts. Record each consumer to input relationship. Register every required alias. Preserve shared inputs across campaigns.
2. Use the local `registry.cmd protect` command for a single result or `registry.cmd register` with a private task manifest for a batch. Use `update` for other changed paths. Query the result and confirm the inputs in both directions. Record replacements separately. A new result does not release earlier raw evidence.
3. Include a portable artifact manifest or existing equivalent in the task evidence with relative identifiers, source revision, dependencies, size, relevant dates, available digests and their verification level. In the handoff state the registry task ID, registered count, exceptions and verification performed. Keep private database files, absolute host paths, local mappings, unredacted exports and backups outside Git.
4. Where the shared registry is unavailable, retain the portable manifest and report registration as pending. The responsible local operator must resolve the identifiers and register the task before any storage decision. No scientific test or hardware run is required just to index artifacts.

## Retention

Unknown, missing, ambiguous, changed, active, historical, failure evidence, shared and referenced material stays on hold. Path and digest hints are discovery aids. Check actual manifests, README, Replay and reproduce requirements, running jobs, reservations, donor ancestry and the full set of projects before proposing any storage change. No registry operation grants permission to remove, move, overwrite or hard-link an artifact. Obtain separate explicit authorization for such changes.

Use the [Windows registry tool and examples](https://github.com/demirturk/tls_aware_dpr_soc/tree/main/tools/evidence_registry) in a private deployment shared by all four repositories. The tool is optional for external reproduction. Keep the repository's normal reproducible instructions and manifests complete without a local registry.
