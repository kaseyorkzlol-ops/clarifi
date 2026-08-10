# ClariFi detection dataset

This directory contains metadata and tooling, never live malicious pages. Routine tests use inert HTML snapshots: scripts are removed, forms and links are neutralized, remote resources are removed, and domains use reserved `.example` names where possible. Never store credentials, personal/payment data, browser profiles, executable payloads, or malware.

`development` is the only split whose individual errors may be inspected while tuning. `validation` is used for aggregate candidate selection and should not be repeatedly mined for examples. `holdout` is private, curator-owned, family-grouped, and frozen. Its plaintext manifest and fixtures must live outside the repository; only its SHA-256 lock file may be committed.

The 52 existing benchmark fixtures are registered as `development` bootstrap data because they have already been repeatedly observed during rule development. They are useful regression tests, not an unbiased performance estimate.

Commands:

```powershell
node clarifi-extension/tests/detection-eval-runner.js --split development
node clarifi-extension/tests/detection-eval-runner.js --manifest path/to/validation.jsonl --split validation
node clarifi-extension/tests/detection-eval-runner.js --audit path/to/development.jsonl,path/to/validation.jsonl,X:/private/holdout.jsonl
$env:CLARIFI_HOLDOUT_APPROVED='final-evaluation'; node clarifi-extension/tests/detection-eval-runner.js --manifest X:/private/holdout.jsonl --split holdout --lock clarifi-extension/dataset/holdout.lock.json
node clarifi-extension/scripts/create-holdout-lock.mjs X:/private/holdout.jsonl clarifi-extension/dataset/holdout.lock.json
node --test clarifi-extension/tests/dataset-framework.test.js
```

Manifest records are JSON Lines and are validated against `schema.json`. Each record points to an inert fixture, supplies the interaction input required by the current detector, and carries labels/provenance. Family IDs must be assigned before splitting. The audit rejects cross-split exact fixture hashes, normalized-content duplicates, domains, campaign families, and template families.

Independent collection starts from `reviewer-worksheet.csv` and `intake-record.template.json`. Curator intake records use `split=unassigned`; only the curator assignment step may replace it with an evaluation split. See `docs/dataset-collection-handbook.md`.

```powershell
node clarifi-extension/scripts/dataset-intake.mjs --manifest X:/curator/intake.jsonl --report X:/curator/intake-report.json
$env:CLARIFI_VALIDATION_KEY='curator-secret-1'; $env:CLARIFI_HOLDOUT_KEY='curator-secret-2'; node clarifi-extension/scripts/dataset-intake.mjs --manifest X:/curator/intake.jsonl --assign X:/curator/assigned --role curator
```
