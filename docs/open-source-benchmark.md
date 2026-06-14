# Clean-Room Browser Security Benchmark

Date reviewed: June 14, 2026

## Scope and Clean-Room Rules

This benchmark studies public product behavior, official documentation, published
architecture descriptions, and licensing terms. It does not copy competitor
source code, rule syntax, filter lists, test cases, user-interface text, or
implementation details.

ClariFi should treat the projects below as evidence that certain product and
architecture patterns work, not as code donors.

Hard boundaries:

- Do not copy or translate GPL-licensed implementation code into ClariFi.
- Do not import uBlock Origin, uBlock Origin Lite, EasyList, EasyPrivacy,
  Privacy Badger, or other third-party rule/filter data without a separate
  legal and licensing review.
- Do not recreate distinctive competitor UI, naming, icons, warning text, or
  interaction flows.
- Do not infer private Malwarebytes architecture from marketing claims.
- Build ClariFi rules from its own threat model, fixtures, field observations,
  and independently written evidence model.
- Keep ClariFi focused on risky interactions rather than becoming a general ad
  blocker or a replacement for browser-level malware protection.

## 1. uBlock Origin

**Core product promise**

uBlock Origin presents itself as a CPU- and memory-efficient, wide-spectrum
content blocker. It blocks ads, trackers, popups, malware sites, and other
unwanted content using configurable filter lists and rules.

**Relevant architecture pattern**

The relevant pattern is a mature rule engine with:

- normalized rule categories;
- preprocessed or indexed matching data;
- clear separation between filtering policy and browser-specific integration;
- strong default behavior with optional advanced controls;
- per-site overrides rather than one permanent global decision.

This is an architectural observation only. ClariFi should not copy uBO's rule
syntax, parser, matcher, source layout, or filter data.

**Performance lesson**

Large protection systems need to avoid repeatedly scanning every rule against
every event. Rules should be grouped by interaction type and inexpensive
eligibility checks should run before detailed evaluation.

For ClariFi, a page should not run fake-download rules when there is no download
or install interaction, and should not run sensitive-form rules when there are
no sensitive fields.

**UX lesson**

Strong defaults can serve most users while site-specific controls give users a
way out when protection breaks a legitimate workflow. Advanced diagnostics
should not dominate the normal experience.

**What ClariFi should learn**

- Centralize evidence definitions instead of scattering phrases across event
  handlers.
- Separate detection, scoring, intervention, and user override policy.
- Keep the default experience quiet.
- Make exceptions local to a site and reversible.
- Maintain regression fixtures for both threat detection and site breakage.

**What ClariFi should avoid copying**

- General-purpose ad and tracker blocking.
- uBO filter syntax or parsing behavior.
- Filter lists, cosmetic filters, or community list data.
- Advanced firewall-style controls that would overwhelm ClariFi's target user.
- GPL-licensed source code, tests, or generated assets.

**Connection to ClariFi's niche**

- Fake CAPTCHA traps and scareware can use an independently designed local rule
  registry.
- Fake download buttons can be evaluated only near download-like controls.
- Suspicious links can use destination evidence without becoming a universal
  request blocker.
- Sensitive forms can have their own evidence group and intervention threshold.
- Deceptive permission prompts can be matched as interaction chains rather than
  isolated keywords.

**Possible ClariFi-specific implementation idea**

Create a ClariFi-owned `EvidenceRule` registry grouped by `permission`,
`download`, `scareware`, `link`, and `sensitive-form`. Each rule would declare
the evidence it requires, the interaction types it applies to, and the
explanation label it contributes. The registry would be written from ClariFi's
existing fixtures and product policy.

**Licensing risk or caution**

uBlock Origin is licensed under GPLv3. Its bundled and optional filter lists
have their own licenses. Architectural concepts are safe to study, but copying
code, tests, rule syntax implementations, or list contents could create
copyleft or data-license obligations.

## 2. uBlock Origin Lite and MV3 Declarative Filtering

**Core product promise**

uBlock Origin Lite is an efficient Manifest V3 content blocker. Its public
description emphasizes declarative operation: the browser applies filtering
rules and performs content-script injection without a permanently running
extension process.

**Relevant architecture pattern**

The important pattern is browser-owned execution:

- static rulesets are packaged ahead of time;
- enabled groups can be selected without rebuilding the matcher at runtime;
- dynamic rules are reserved for user or product state that must persist;
- the service worker wakes mainly for configuration and user interaction.

Chrome's `declarativeNetRequest` API lets the browser block or modify requests
from declarative rules without an extension inspecting request content.

**Performance lesson**

Precompiled and browser-executed rules can reduce JavaScript work, service-worker
wakeups, and steady-state memory use. Declarative APIs also impose quotas and
expressiveness limits, so they are best used for narrow, stable network rules.

**UX lesson**

Protection levels or ruleset groups are easier to understand than hundreds of
individual toggles. Users should be able to increase or reduce protection for a
specific site without learning rule syntax.

**What ClariFi should learn**

- Precompile stable evidence groups when practical.
- Let the browser handle simple known-domain blocking where it clearly helps.
- Keep DOM interaction detection event-driven because DNR cannot understand
  fake CAPTCHA wording, deceptive buttons, or sensitive form context.
- Use the service worker as coordination and enrichment infrastructure, not as
  a continuously active scanner.

**What ClariFi should avoid copying**

- Treating DNR as a replacement for ClariFi's interaction-risk model.
- Importing uBOL rulesets or their source filter lists.
- Blocking broad request categories unrelated to ClariFi's promise.
- Adding permissions before a concrete ClariFi use case and test plan exists.

**Connection to ClariFi's niche**

- Known dangerous destinations could optionally be blocked by a small,
  ClariFi-owned DNR ruleset.
- Fake CAPTCHA, fake download, scareware, sensitive-form, and permission-prompt
  detection still require local DOM and interaction evidence.
- Suspicious links can combine local evidence with a small declarative deny set,
  while avoiding destination navigation or page fetching.

**Possible ClariFi-specific implementation idea**

After the local evidence registry is stable, test an optional static DNR ruleset
containing only independently sourced, license-cleared, high-confidence domains
already maintained by ClariFi. Keep explanation and interaction decisions in
ClariFi's scoring layer.

**Licensing risk or caution**

uBO Lite is GPL-licensed and depends on rule/filter sources with separate
licenses. Do not copy its conversion pipeline, packaged rules, or source lists.
Chrome's DNR API documentation can be used directly, but ClariFi must design its
own rules and remain within Chrome's static, dynamic, session, and regex limits.

## 3. Privacy Badger

**Core product promise**

Privacy Badger automatically learns to block hidden trackers based on observed
behavior. It also provides user-visible controls and click-to-activate
replacements for potentially useful third-party widgets.

**Relevant architecture pattern**

The relevant pattern is accumulated local evidence:

- observe behavior across contexts;
- require repeated or stronger evidence before distrusting an entity;
- remember decisions locally;
- allow a user to override learned behavior;
- degrade or replace risky embedded functionality rather than always destroying
  the entire page experience.

Privacy Badger's public FAQ says it tracks third-party behavior and can block a
third party after observing tracking on multiple sites. It also receives
periodic learning updates. ClariFi should learn from the confidence-building
pattern, not reproduce its tracker model.

**Performance lesson**

Persist compact conclusions rather than repeatedly recomputing the full history.
Learning systems need bounded storage, expiry, and stable keys.

**UX lesson**

Users benefit from reversible, site-specific controls and partial intervention.
A warning or replacement can preserve the surrounding page instead of treating
the whole site as unusable.

**What ClariFi should learn**

- Remember user-confirmed trust and false positives locally.
- Require repeated evidence before globally trusting or distrusting a domain.
- Apply expiry and confidence to learned decisions.
- Keep the risky interaction blocked or interrupted without unnecessarily
  disabling the entire page.

**What ClariFi should avoid copying**

- Cross-site tracker-learning logic.
- Privacy Badger's thresholds, data structures, UI controls, or training data.
- Automatically converting one user override into permanent global trust.
- Allowing learned trust to suppress known-bad reputation or decisive local
  evidence.

**Connection to ClariFi's niche**

- A user could snooze fake CAPTCHA or download warnings on one site.
- Repeated "False positive" feedback could create local, expiring trust.
- Repeated "Missed risk" feedback could increase scrutiny for a local domain.
- Sensitive forms should never become trusted solely because a user previously
  continued once.
- Deceptive permission prompts should retain decisive status when the current
  page contains the full permission-plus-content-gate chain.

**Possible ClariFi-specific implementation idea**

Add a local `siteDecision` record with hostname, decision type, reason,
confidence, first/last seen timestamps, expiry, and rule category. Use it as
supporting evidence only; do not let it override a confirmed threat source or a
high-confidence interaction trap.

**Licensing risk or caution**

Privacy Badger is licensed under GPLv3+. Its implementation, tests, generated
learning data, UI, and training pipeline must not be copied. The general idea of
local, confidence-based memory can be independently implemented from ClariFi's
own requirements.

## 4. Malwarebytes Browser Guard

**Core product promise**

Malwarebytes markets Browser Guard as a broad browser shield against ads,
trackers, malicious sites, phishing, credit-card skimmers, suspicious downloads,
and scam/fraud patterns, with site-specific controls and allow lists.

**Relevant architecture pattern**

Malwarebytes does not publicly document enough internals to make a responsible
code-level architecture comparison. The useful observable product pattern is a
layered protection surface:

- known-site reputation;
- heuristic or risky-pattern protection;
- download and phishing protection;
- focused controls and reports;
- clear user visibility into what was stopped.

This is a product inference from public feature descriptions, not a claim about
its private implementation.

**Performance lesson**

Broad security products risk accumulating overlapping detectors. ClariFi should
keep expensive checks behind interaction gates and avoid repeatedly analyzing
passive page text.

**UX lesson**

Users understand concrete categories such as suspicious download, phishing,
insecure login, and scam/fraud more readily than an unexplained numeric risk
score. Site controls and allow lists are expected safety valves.

**What ClariFi should learn**

- Name the risky interaction in plain language.
- Show the evidence that caused the warning.
- Provide a local allow/snooze path.
- Give users lightweight feedback controls.
- Distinguish known-dangerous reputation from heuristic suspicion.

**What ClariFi should avoid copying**

- Expanding into ads, trackers, cookie banners, antivirus, or full endpoint
  protection.
- Mimicking Malwarebytes branding, feature names, warning designs, or copy.
- Claiming equivalent malware, skimmer, or download scanning capability without
  the necessary data and infrastructure.
- Guessing at or reverse-engineering proprietary internals.

**Connection to ClariFi's niche**

- Fake download buttons should produce a "Suspicious download prompt"
  explanation.
- Scareware should identify virus claims, support phone numbers, or remote
  support actions.
- Sensitive forms should explain credential, payment, identity, and destination
  evidence.
- Suspicious links should distinguish reputation matches from local mismatch
  heuristics.
- Fake CAPTCHA and permission traps should be labeled as deceptive permission
  requests, not generic malware.

**Possible ClariFi-specific implementation idea**

Standardize a small set of ClariFi-owned evidence labels such as `Permission
gate`, `Forced software install`, `Fake security claim`, `Support contact
pressure`, `Destination mismatch`, and `Sensitive form destination`. Each
warning should show no more than the strongest two or three labels.

**Licensing risk or caution**

Browser Guard should be treated as proprietary unless Malwarebytes explicitly
publishes and licenses a relevant component. Public marketing pages support
product comparison only. Do not copy text, graphics, UI composition, rules,
datasets, or extension behavior through reverse engineering.

## 5. Chrome Safe Browsing and Built-In Browser Warnings

**Core product promise**

Chrome Safe Browsing warns users about known or suspected dangerous sites,
downloads, and extensions. Standard protection focuses on known dangers;
Enhanced protection can check additional URL, page, extension, system, and
download information for potential new threats.

**Relevant architecture pattern**

The useful pattern is layered reputation:

- a high-confidence list or service for known threats;
- privacy-aware lookup behavior;
- stronger optional cloud checks for uncertain cases;
- a browser-controlled interstitial before navigation or download;
- an explicit user override for exceptional cases.

**Performance lesson**

Known-threat lookup should be fast and separate from heuristic DOM analysis.
Cloud enrichment should be bounded, cached, and invoked only when it can change
the decision.

**UX lesson**

Warnings should clearly identify what is dangerous, interrupt only at a
meaningful boundary, and still provide a deliberate override. Browser warnings
also show the value of making strong protection the default while exposing more
data-intensive protection as an explicit choice.

**What ClariFi should learn**

- Treat confirmed reputation as stronger than textual heuristics.
- Warn at click, download, permission, or form-submit boundaries.
- Keep overrides deliberate and loggable.
- Explain whether a warning came from known reputation or local behavior.
- Preserve privacy by sending the minimum information required for enrichment.

**What ClariFi should avoid copying**

- Recreating Chrome's full-page warning design or wording.
- Presenting ClariFi heuristic results as browser-certified malware findings.
- Sending full browsing content to a backend by default.
- Duplicating a warning when Chrome has already blocked the same action unless
  ClariFi adds materially different interaction evidence.

**Connection to ClariFi's niche**

- Safe Browsing is strongest for known dangerous URLs and downloads.
- ClariFi can complement it by detecting on-page fake CAPTCHA instructions,
  deceptive download controls, scareware text/actions, suspicious form
  destinations, and permission traps before browser reputation catches up.
- ClariFi should defer to browser warnings when a destination is already known
  dangerous.

**Possible ClariFi-specific implementation idea**

Use a clear evidence-source field: `Local interaction evidence`, `Local trust
memory`, `ClariFi reputation`, or `Browser/known-threat signal`. Cache
hostname-only reputation results with short expiry and never fetch or navigate
to the suspicious destination from the user's active browsing session.

**Licensing risk or caution**

Google Safe Browsing's public API is documented as non-commercial; commercial
use is directed to Google Web Risk. API terms, privacy disclosures, quotas, and
data handling must be reviewed before production use. Chrome warning UI and
branding should not be imitated.

## Recommended ClariFi Improvements, Ranked

| Rank | Improvement | Expected benefit | Implementation risk | False-positive risk | Timing |
|---:|---|---|---|---|---|
| 1 | Local rule/evidence registry | Centralizes independently written evidence definitions, explanations, thresholds, and fixture ownership. Reduces policy drift across interaction types. | Medium: requires careful migration without changing behavior. | Low if migrated fixture-first and category by category. | **Now** |
| 2 | Explanation/evidence labels | Makes warnings understandable and allows tests to assert why a result occurred, not only its score. | Low: existing signals already contain much of the data. | Low; clearer labels may reveal existing ambiguity rather than create it. | **Now** |
| 3 | Event-driven scanning budget | Reduces repeated DOM work by gating scans on relevant mutations, controls, interactions, and bounded follow-ups. | Medium: missed dynamic traps are possible if budgets are too strict. | Low for over-warning; moderate missed-risk risk. | **Now, after measurement** |
| 4 | User feedback: Helpful / False positive / Missed risk | Creates labeled product evidence and exposes recurring false positives and misses. | Medium: requires privacy-safe storage, event schema, and abuse controls. | Low directly; poor use of feedback could later bias rules. | **Now, local-first** |
| 5 | Site-specific snooze/allow controls | Gives users a reversible escape hatch and reduces frustration on legitimate sites. | Medium: exception scope and expiry must be precise. | Medium missed-risk risk if trust is broad or permanent. | **Now, with expiry** |
| 6 | Local trust memory | Avoids repeating warnings the user has already reviewed and supports confidence-based personalization. | Medium-high: trust precedence, expiry, and shared-host boundaries are subtle. | High if learned trust suppresses decisive evidence. | **Later, after feedback controls** |
| 7 | Precompiled rule groups | Reduces runtime parsing and makes interaction-specific evaluation predictable. | Medium: build tooling and generated artifact management are required. | Low if generated output is verified against the same fixtures. | **Later, after registry stabilization** |
| 8 | Backend reputation lookup | Adds fresh known-domain evidence and helps distinguish known threats from heuristic suspicion. | High: privacy, uptime, latency, cache, cost, licensing, and commercial API terms. | Medium if stale or low-confidence reputation is overweighted. | **Later; hostname-only and bounded** |
| 9 | Optional declarativeNetRequest usage | Lets Chrome cheaply block a small set of high-confidence known-dangerous network destinations. | High: permissions, quotas, rule lifecycle, debugging, and cross-browser behavior. | Medium; network rules can break legitimate shared infrastructure. | **Later, narrow opt-in experiment** |
| 10 | Remote browser isolation as future only | Could isolate truly unknown, high-risk browsing in a separate environment. | Very high: infrastructure, privacy, latency, rendering, identity, cost, and compliance. | Low direct false positives, but high product complexity and user friction. | **Not now; future research only** |

## Recommended Next Implementation Step

Implement the local rule/evidence registry as a behavior-preserving internal
refactor:

1. Define a ClariFi-owned rule schema for applicability, required evidence,
   signal type, weight, explanation label, and intervention eligibility.
2. Migrate one category first, preferably notification permission traps.
3. Keep existing scoring thresholds and output objects unchanged.
4. Require the full 139-fixture suite to pass before and after migration.
5. Add tests for rule identity and explanation labels without importing any
   competitor rule format or list.

This gives ClariFi the largest maintainability and performance foundation while
keeping product behavior stable and licensing exposure low.

## Sources

- [uBlock Origin repository and README](https://github.com/gorhill/uBlock)
- [uBlock Origin GPLv3 license](https://github.com/gorhill/uBlock/blob/master/LICENSE.txt)
- [uBlock Origin Lite repository and README](https://github.com/uBlockOrigin/uBOL-home)
- [Chrome declarativeNetRequest API](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest)
- [Privacy Badger FAQ](https://privacybadger.org/)
- [Privacy Badger repository and GPLv3+ notice](https://github.com/EFForg/privacybadger)
- [Malwarebytes Browser Guard product page](https://www.malwarebytes.com/browserguard)
- [Google Safe Browsing developer documentation](https://developers.google.com/safe-browsing)
- [Chrome Safe Browsing protection levels](https://support.google.com/chrome/answer/9890866)
