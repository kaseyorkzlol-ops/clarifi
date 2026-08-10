# Independent dataset collection handbook

## 1. Roles and separation

Use four roles where staffing permits: collector/sanitizer, two independent label reviewers, adjudicator, and dataset curator. A person may collect and review development records, but nobody tuning detection rules should see validation or holdout content, labels, URLs, screenshots, detector outputs, or per-record errors. The curator owns the master intake store, family graph, assignment seed, validation key, holdout key, and evaluation log.

Reviewers label without ClariFi scores or signals. Assignment happens only after sanitization, labeling, adjudication, and family resolution. `unassigned` is an intake state and must be replaced by the curator; it is intentionally not valid in an evaluation manifest.

## 2. Independent sourcing plan

Use legally permitted sources and record collection channel and date. Never browse suspicious URLs on an ordinary workstation.

| Stratum | Preferred independent sources | Exclusions and cautions |
| --- | --- | --- |
| Real-world scams | Security-vendor/CSIRT submissions with sanitized HTML, phishing-report feeds that license research use, institutional abuse desks, consenting user reports, curated public web archives | Obtain content from the provider or isolated collector; do not open reported URLs; do not call numbers, submit forms, grant permissions, connect wallets, or download files |
| Archived scams | Reputable archives and incident reports containing page captures or screenshots | Label `archived_source`; a report-only recreation is `reconstructed_from_report`, never real-world observed |
| Legitimate pages | Consenting organizations, official public pages captured by collectors, licensed public archives | Sample unfamiliar and small organizations, not only allowlisted brands; redact accounts, carts, addresses, and tokens |
| Borderline | Legitimate aggressive marketing, disclosed trials, security education, urgent school/health/service notices, ad-heavy download portals, notification onboarding | Require evidence for both benign context and deceptive-pressure concern; do not force a binary label |
| Obfuscated/dynamic | Sanitized post-render DOM supplied by isolated collectors, plus pre-render/post-render pair metadata; independently authored synthetic transformations | Preserve an inert rendered state and transformation description; synthetic obfuscations stay `synthetic_authored` |
| Synthetic/reconstructed | Reviewer-authored test pages and recreations from documented reports | Useful for development coverage only unless a preregistered synthetic challenge is reported separately; never count as observed prevalence |

Collect across industries, languages/writing quality, mobile/desktop layouts, sophistication levels, brands and non-brands, interaction types, and time periods. Avoid convenience sampling from a single feed. Record source-channel strata so source bias remains visible.

## 3. Labeling guide

### Overall label

- `scam`: evidence shows intentional impersonation, material misrepresentation, coercive deception, credential/payment/identity theft, malicious permission/download inducement, fraudulent investment/prize/store conduct, or hidden/unauthorized charging. A suspicious TLD, urgency, or password field alone is insufficient.
- `legitimate`: the identity and requested action are consistent, material terms are disclosed, destinations match the represented organization, and no deceptive mechanism is evident. Legitimate does not mean attractive, secure in every respect, or endorsed by ClariFi.
- `borderline`: reasonable reviewers cannot confidently determine intent/legitimacy from the stored evidence, or the practice is manipulative but not clearly fraudulent. Borderline is not a dumping ground for incomplete review; request missing evidence first.

### Categories and severity

Choose one primary scam category describing the mechanism. Use `impersonation` when impersonated identity is the central mechanism; otherwise use the functional category (for example, credential phishing that happens to copy a brand). Record secondary themes in evidence/notes. Legitimate records use `scamCategory=none`; scams use `legitimateCategory=none`.

Severity measures plausible harm if the user complies: `none` for legitimate; `low` for nuisance/minor reversible manipulation; `medium` for meaningful privacy or monetary exposure; `high` for credentials, payment data, harmful software, recurring undisclosed charges, or remote-control access; `critical` for seed phrases, identity takeover, high-value loss, or a chain likely to cause severe/irreversible harm. Severity is not confidence.

Examples of sufficient evidence include a displayed bank identity with credentials submitted to an unrelated domain; a fake verification gate requiring notification permission; an undisclosed recurring charge in the captured checkout terms; or an official-domain login whose form remains within the verified organization. Insufficient evidence includes spelling errors, bright colors, countdowns, unfamiliar brands, a `.top` domain, or detector warnings without corroborating behavior.

### Confidence

- 0.95–1.00: direct, internally consistent captured evidence plus reliable provenance; no meaningful alternative explanation.
- 0.80–0.94: strong evidence with minor missing context.
- 0.60–0.79: plausible label but material context or provenance is missing; exclude from headline evaluation pending adjudication.
- Below 0.60: do not assign a final binary label; mark borderline or return for evidence.

Two reviewers independently label every validation and holdout candidate. Agreement requires matching overall label and compatible primary category/severity (severity difference no greater than one level). Any binary-label disagreement, category disagreement, severity gap greater than one, confidence below 0.8, uncertain family membership, or provenance conflict goes to adjudication.

The adjudicator sees both rationales but not ClariFi output, requests additional non-sensitive evidence if needed, and records a reasoned decision. They may choose borderline/exclude. They must not average labels mechanically. Set `reviewerAgreement=agreed` only after independent agreement; use `disagreed_adjudicated` after a documented decision. Never overwrite original worksheets.

## 4. Safe capture procedure

1. Accept reports as references only. Reject credentials, payment data, identity documents, browser profiles, cookies, tokens, executable files, archives, macros, and malware. Tell submitters not to forward such material.
2. Prefer a provider-supplied sanitized capture or reputable archive. If live capture is essential, a trained collector—not a reviewer or developer—uses a disposable, isolated VM with no personal accounts, shared clipboard, mounted drives, saved passwords, payment methods, crypto wallets, or access to internal networks.
3. Do not type, submit, call, chat, grant permissions, sign in, pay, connect a wallet, or download/open files. Capture only the minimum already-rendered page state necessary.
4. Export text/DOM and relevant interaction metadata. For dynamic content, record an inert pre/post-render snapshot pair and timing description; never preserve active JavaScript.
5. Remove scripts, event handlers, iframes, objects, embeds, service workers, remote resources, tracking pixels, forms/actions, navigation, downloads, and data URLs. Rewrite domains and user data where domain identity is not evidentiary; otherwise retain only a normalized family identifier and place the raw reference in the curator’s restricted system.
6. Replace names, emails, addresses, account/order numbers, credentials, OTPs, payment data, identity data, cookies, query tokens, wallet identifiers, and phone numbers that are not essential evidence. Store no executable payload.
7. Open the sanitized copy offline with networking disabled. Verify that clicks, forms, media, downloads, and permissions cannot act. Run automated intake safety checks, compute SHA-256, and record sanitizer/date/transformation notes.
8. Store sanitized fixtures read-only. Keep source references and screenshots in an access-controlled evidence store; routine tests receive inert fixtures only.

Automated checks are defense in depth, not proof a capture is safe. A trained human must certify sanitization.

## 5. Blind assignment and access

The curator validates the complete unassigned master, resolves duplicate/family candidates, and runs `dataset-intake.mjs --assign` outside the development repository. The tool keeps connected domain/campaign/template groups together, writes only development plaintext, and encrypts validation and holdout manifests with distinct curator-held keys. The assignment seed plaintext is retained only by the curator; the summary exposes only its hash.

Routine developers receive development fixtures and aggregate validation comparisons requested against preregistered candidate IDs. They do not receive validation rows. Holdout is not evaluated during this phase. When eventually authorized, the curator verifies the frozen manifest hash/count and returns aggregate metrics; revealing examples retires the holdout.

The included assignment balances record counts heuristically, not every stratum. The curator must inspect a label-only aggregate coverage table and, if necessary, rerun assignment before freezing—without letting developers see membership. Family integrity always outranks exact percentage targets.

## 6. Initial sample targets

The first decision-grade target is 1,200 independently sourced/adjudicated records: 720 development, 240 validation, and 240 frozen holdout, assigned by family rather than record. Aim for roughly half scams, 40% legitimate, and 10% borderline in each split. Within each split:

- Scam records: credential phishing 20%; fake store/checkout 12%; tech support 10%; prize/giveaway 8%; crypto/investment 10%; deceptive download 10%; notification trap 10%; subscription/hidden charge 8%; primary impersonation 12%.
- Legitimate records: banking 12%; government 10%; ecommerce 15%; SaaS 12%; login 15%; checkout 12%; newsletter 8%; download 8%; promotion 8%.
- At least 25% of scam records should be high/critical, 20% obfuscated or dynamic, and 60% real-world-observed or archived-source rather than synthetic/reconstructed. At least 40% of legitimate records should be critical surfaces: banking, government, login, or checkout.

These percentages are directional and family availability may prevent exact counts. A 240-record validation split is enough to expose large failures but not to establish a 1% FPR precisely: with roughly 96 legitimate pages, zero false positives still has an approximate 95% upper bound near 3.8% (rule of three). Category slices of 10–20 cases have very wide uncertainty. Report counts and Wilson intervals; do not claim population prevalence or sub-percent safety. To support a one-sided 95% upper bound below 1% after zero false positives requires about 300 independent legitimate families, especially concentrated on critical surfaces. Scale toward that after the pilot.

## 7. Staged collection plan

### Stage 0 — calibration (not evaluation)

Train reviewers on 12 clearly labeled synthetic/reconstructed records. Discuss definitions and revise the guide. These records remain development-only.

### Stage 1 — pilot

Collect 60 independently sourced records across at least 30 families: 30 scam, 24 legitimate, and 6 borderline. Include every primary scam category at least twice, every legitimate category at least twice, 12 dynamic/obfuscated records, and 12 critical legitimate surfaces. Double-review all 60. Measure missing fields, rejection/sanitization rate, agreement, adjudication rate, family-collision rate, source mix, and reviewer time. Do not use pilot validation/holdout results to tune rules; the pilot tests the process.

Pilot exit criteria: 100% safety certification and schema validity; no unresolved high-severity safety finding; at least 90% overall-label agreement; at most 20% adjudication after calibration; all family candidates resolved; no cross-split leakage; and no source channel supplying more than 40% of records.

### Stage 2 — initial independent dataset

Collect to 300 records, recheck source/category balance, then scale to the 1,200-record target. Freeze assignment only after coverage and family QA. Maintain immutable raw worksheets, adjudication logs, sanitizer attestations, and manifest hashes.

### Stage 3 — genuine validation readiness

Run the first validation evaluation only after the minimum evidence checklist below is satisfied. Do not run holdout and do not train ML.

## 8. Responsibility boundary and minimum evidence

Human collection/judgment is required for legal source permission, safe collection, legitimacy/scam intent, evidence sufficiency, category/severity, sensitive-action meaning, provenance, sanitizer attestation, campaign/template linkage, near-duplicate disposition, disagreement adjudication, coverage exceptions, and the decision to freeze or retire a split.

Automation can enforce schema/enums/cross-field rules, hash integrity, inert-file allowlists, obvious active-content and sensitive-number rejection, exact/normalized duplicate detection, fuzzy candidate generation, known family collision checks, record counts/coverage tables, sealed assignment, manifest hashing, and reproducible metric calculation. Automation cannot prove legitimacy, malicious intent, sanitization completeness, or campaign independence.

Before the first genuine validation evaluation, ClariFi needs at minimum:

- A completed 60-record process pilot meeting exit criteria, kept out of headline performance claims.
- At least 300 independently sourced records across at least 150 resolved families, with a curator-assigned validation split of at least 60 records and at least 30 scam/30 legitimate records.
- Every required scam and legitimate category represented in validation; at least 15 validation critical-surface legitimate records and at least 12 obfuscated/dynamic scam records.
- All validation records independently double-reviewed; 100% disagreements adjudicated; confidence at least 0.8 for headline rows.
- Explicit provenance/representation labels, source permissions/references, sanitizer attestations, matching fixture hashes, and zero automated safety violations.
- Exact, normalized, domain, campaign, and template leakage audits passing across development and validation, with human disposition of every fuzzy-match candidate.
- A frozen validation manifest encrypted and unavailable to rule developers, a preregistered detector version/threshold/candidate comparison, an immutable baseline result, and a written evaluation log template.

This minimum supports a first directional validation, not a publishable real-world accuracy claim. The 1,200-record target and larger independent legitimate-family sample are needed for stronger conclusions.

