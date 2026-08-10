# Detection evaluation protocol

## Purpose and decision unit

The dataset estimates interaction-level warning performance, not whether arbitrary page text sounds suspicious. One record represents one page plus one concrete interaction (scan, link, form, permission, popup, or download). Report page-level results separately if that unit is added later.

The existing 52-case benchmark is a development regression suite. Its 100% result is expected on tuned synthetic fixtures and must not be presented as real-world accuracy.

## Split policy

Assign immutable `domainFamily`, `campaignFamily`, and `templateFamily` identifiers before splitting. Group all pages from a registrable domain, cloned kit/template, brand-targeted campaign, redirect chain, or coordinated collection batch. Split whole connected components, never individual pages. A recommended initial allocation is 60% development, 20% validation, and 20% holdout by family, stratified by overall label, category, severity, representation, industry, language/style, sophistication, and interaction type.

- Development: rule writing, threshold tuning, debugging, augmentation, and individual error review.
- Validation: aggregate comparison of predeclared candidates. Log each evaluation. Do not change a candidate because of an individual validation page; after substantial validation-driven work, retire that validation version and curate a new one.
- Frozen holdout: curated by a person who is not tuning the detector, stored outside the repository, hash-locked before development, run only for a named release/final decision. Developers receive aggregate reports by default, with individual rows retained by the curator for post-release analysis. Any inspection retires the set.

Temporal collection is preferred: develop on older campaigns, validate on later campaigns, and hold out the newest sealed collection window. Deduplicate before splitting using raw SHA-256, normalized DOM/text hashes, perceptual screenshots where legally/safely available, registrable domains, form destinations, phone/wallet identifiers (hashed), page titles, n-gram similarity, and campaign/template graph components. The audit in the runner enforces identifiers, domain/family collisions, exact hashes, and normalized-content hashes; a curator should additionally run perceptual and fuzzy similarity checks.

## Coverage and sampling

Each scam category must include high- and medium-severity examples, multiple families, multiple industries/brands, polished and crude writing, sparse and dense layouts, obfuscated text, split text nodes, encoded strings, delayed/dynamically inserted DOM snapshots, and redirects. Required scam strata are credential phishing, fake stores/checkouts, tech support, prizes, crypto/investment, deceptive downloads, notification traps, subscription/hidden charges, and bank/government/delivery/major-brand impersonation.

Legitimate strata must include banking, government, ecommerce, SaaS, login, checkout, newsletter, download, and promotional pages, including unfamiliar domains and small organizations. Borderline cases should include aggressive but lawful marketing, security education quoting scam language, legitimate urgency, password-reset/2FA flows, trials with clearly disclosed renewal, browser-notification help, and ad-heavy download pages.

Do not optimize only on a balanced dataset. Publish both a balanced diagnostic view and a prevalence-weighted operational view. Record collection channels and date ranges so drift can be measured.

## Labels and review

Use the fields in `dataset/schema.json`. Evidence must be observable and concise; labels must not merely restate a detector signal. Two reviewers independently label every validation and holdout example. Disagreements are adjudicated by a third reviewer or security lead. Confidence below 0.8 or unresolved disagreement is excluded from headline metrics and retained as a separate uncertainty slice. Synthetic examples are never mixed silently with observed-in-the-wild estimates.

Overall labels are `scam`, `legitimate`, or `borderline`. Primary binary metrics exclude borderline records; a separate abstention/borderline analysis reports how the product behaves on them. Severity describes potential user harm (`none`, `low`, `medium`, `high`, `critical`), not detector confidence.

## Safe representations

Capture in an isolated collection environment, never during routine CI. Convert pages to inert, offline bundles: remove scripts, event handlers, iframes, service workers, remote resources, downloads, and navigation; rewrite form actions and links to reserved local targets; replace all user data and tokens; preserve sanitized DOM text, structural attributes relevant to detection, URL features, interaction metadata, and optionally a redacted screenshot. Record a cryptographic hash and transformation log. Do not store credentials, personal information, payment data, session material, executables, macros, archives, or malware. CI must deny network access while evaluating fixtures.

## Metrics and release gates

Report precision, recall, false-positive rate, false-negative rate, F1, confusion matrix, threshold curves, and slices by scam category, legitimate category, severity, representation, and sensitive action. Always compare the identical manifest against a versioned baseline detector or immutable baseline-result snapshot.

False positives on legitimate banking, government, login, and checkout pages are critical regressions. Report both ordinary FPR and a critical-surface FPR/count. A candidate fails the release gate if it adds any critical-surface false positive, worsens critical-surface FPR, reduces high/critical scam recall, or has a confidence interval/regression large enough to be decision-relevant. Suggested initial gates (to revise using product risk tolerance): critical-surface FP count = 0 in validation and holdout; overall legitimate FPR <= 1%; high/critical recall >= 95%; no category with at least 20 examples below 85% recall. Include Wilson confidence intervals once sample sizes support them.

ML earns a trial only if a preregistered model improves validation and then frozen-holdout performance over the same rules baseline, especially recall on obfuscated/dynamic and novel-family scams, without violating critical-surface FP gates. Train only on development families; choose model/hyperparameters on aggregate validation results; calibrate scores on validation; evaluate once on holdout. Prefer an ML signal feeding the existing deterministic interaction policy over an unconstrained page classifier. Compare rules-only, ML-only, and hybrid ablations, latency, model size, calibration, drift, and failure slices.
