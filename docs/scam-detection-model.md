# ClariFi Scam Detection Model

ClariFi is an interaction-risk shield. It does not try to decide whether a whole page is scary. It decides whether the user is about to take a risky action: opening an outbound destination, entering a secret, submitting a sensitive form, or following a permission trap. Attachment and download inspection are not claimed until dedicated handling is implemented.

## Research Basis

Recent public reporting points to a few durable scam patterns:

- FTC reported $12.5B in 2024 fraud losses, with imposter scams accounting for $2.95B. This supports treating brand or institution impersonation as a primary risk signal.
- FBI IC3 reported phishing/spoofing among the top 2024 complaint categories, and crypto investment fraud drove very large losses. This supports special handling for login, OTP, wallet, seed phrase, and investment/crypto flows.
- APWG 2025 trend reporting shows phishing targeting SaaS/webmail, financial institutions, payment, eCommerce, social media, shipping, and crypto. This supports watching those destination categories, not merely keyword mentions.
- CISA notes that AI can make phishing messages grammatically polished, so ClariFi does not rely on bad writing. It prioritizes destination, form, and action evidence.

Useful references:

- FTC fraud losses: https://www.ftc.gov/node/87602
- FBI 2024 Internet Crime Report release: https://www.fbi.gov/news/press-releases/fbi-releases-annual-internet-crime-report
- APWG trends: https://apwg.org/trendsreports
- CISA phishing guidance: https://www.cisa.gov/secure-our-world/recognize-and-report-phishing

## Signals ClariFi Uses

Destination signals:

- Registrable-domain mismatch between visible text and href.
- Visible trusted brand text that opens an unrelated domain.
- Typosquatting and lookalike domains.
- Punycode hostnames.
- IP-address hosts.
- Suspicious TLDs.
- Excessive hyphens, digits, or generated-looking domains.
- URL shorteners.
- Redirect parameters.
- Suspicious path keywords tied to account, billing, shipping, refund, login, prize, wallet, or security flows.
- Known-bad domain and Safe Browsing matches.

External lookups are cached. A deliberate link hover starts a delayed preflight lookup; ordinary page rendering does not send every visible link to an external service. Confirmed Safe Browsing, bundled blocklist, and personal blocklist matches force High regardless of additive score.

Sensitive-action signals:

- Password fields.
- OTP, passcode, security code, or verification-code fields.
- SSN, ID, bank routing/account, card, CVV, payment app, seed phrase, or recovery phrase fields.
- Form-local language about account suspension, refund, billing, delivery fee, tax/government, crypto wallet recovery, prize claim, or urgent verification.

Permission-trap signals:

- Local text such as "Click Allow to confirm you are not a robot" or "Enable notifications to continue."

Predatory popup signals require combinations:

- Blocking overlay structure.
- Security, infection, VPN, or browser-lock claim.
- Forced permission, call, remote-access, or software-install action.
- Phone number, irreversible payment request, or missing clear dismissal.

Generic words such as "browser," "support," "securely," or "download" are not sufficient alone.

## Signals ClariFi Intentionally Ignores

These are context only and should not make a page Medium or High by themselves:

- Gmail inbox rows or message previews.
- Google Search snippets.
- Social feed posts.
- Dashboard rows.
- News articles discussing scams, IRS, passwords, crypto, banks, payments, or fraud.
- Benign sale urgency.
- School, event, application, scholarship, or appointment deadlines.
- Trusted Google/Gmail/official login pages with no suspicious destination or local form context.

## Passive Page Cap

The following page types have ambient page risk capped at Low:

- `search_results`
- `webmail_inbox`
- `social_feed`
- `dashboard`
- `news_article`

On these pages, ClariFi may still warn on an individual suspicious outbound link, sensitive form, or permission trap. The container page itself stays Low because the user has not yet taken a risky action.

Implementation invariant: passive surfaces must not receive inline DOM flags at all. The content script returns early with `interactionMode: "preclick_only"` for Gmail inbox/list views, Google Search, Reddit/social feeds, dashboards, and news articles. Link hover/click scoring still runs, but page text and preview rows do not create Medium or High page risk.

## Severity

High requires at least one high-confidence interaction or external signal:

- Known-bad domain or Safe Browsing social-engineering match.
- Link text claims a trusted brand but href opens an unrelated domain.
- Brand impersonation plus credential, payment, OTP, bank, SSN, card, or seed phrase request.
- Suspicious destination plus sensitive form.
- Untrusted domain plus OTP/security-code request.
- Seed phrase or recovery phrase request.
- Notification permission trap.
- Suspicious payment, crypto, wire, gift-card, or shipping-fee flow.

Medium includes:

- Suspicious URL alone.
- Shortener or redirect with risky local context.
- Suspicious TLD plus account/payment language.
- Unknown login or checkout page with weak supporting signals.

Low includes:

- Passive page text only.
- Normal urgency without sensitive action.
- Trusted login with no suspicious local context.

## LLM Policy

LLM analysis is optional explanation, not the primary detector.

It may be used only as:

- Manual "Explain this warning."
- Optional second opinion after deterministic ClariFi signals produce Medium or High.

It must not:

- Block by itself.
- Send full Gmail inbox text.
- Send full Google Search result text.
- Treat passive page text as proof of scam.

Allowed LLM evidence:

- URL.
- Link text.
- Local container text.
- Form labels.
- Deterministic signal list.
- Combination summary.

## Future Architecture

Remote browser isolation could eventually inspect a suspicious destination in a separate, disposable environment. It is intentionally not part of this release. ClariFi pre-click checks must never navigate the user's active tab or directly fetch the candidate destination merely to scan it.
