# ClariFi Interaction-Risk Architecture

ClariFi protects users before a risky action. It does not treat a page's full text as proof that the page is a scam.

## Decision Unit

The decision unit is an `InteractionRisk` object:

```text
type
pageType
surfaceTrust
url
destinationUrl
localText
surroundingElements
fields
signals
score
severity
explanation
```

The object connects a user action to local evidence and destination evidence. Existing score fields remain available for popup compatibility, but the explanation and intervention policy come from the interaction.

## Surface Classification

Passive surfaces include search results, webmail inboxes, social feeds, dashboards, and news articles. Their ambient page scan is capped at Low unless an independent reputation source identifies the current destination as dangerous.

Unknown sparse pages receive extra context, but sparse layout alone is not a scam signal.

## Interaction Scoring

- Links use the destination URL, displayed destination, nearby anchor/card text, redirect structure, domain mismatch, and reputation signals.
- Sensitive inputs and form submissions use field labels, nearby form text, the current domain, and the form action destination.
- Notification traps require a local permission instruction plus a fake verification or content-access gate. Normal application notification settings remain Low.
- Downloads and popup actions require a forced install/update, scareware, support, or other concrete action chain before intervention.

## Intervention Policy

Page scans are passive context gathering. High-risk intervention is reserved for:

- a locally confirmed notification permission trap;
- a forced download or scareware popup;
- a known dangerous destination;
- a suspicious link the user is opening;
- a sensitive form or field paired with suspicious destination or impersonation evidence.

Trusted and passive surfaces remain quiet unless the interaction itself is risky.

## Future ML Use

Machine learning may become an optional supporting signal after ClariFi has a labeled interaction dataset. It must not replace deterministic destination, field, permission, and reputation evidence, and it must not receive passive full-page inbox or feed text by default.
