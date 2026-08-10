# ClariFi Local Benchmark Results

Generated: 2026-08-10T16:14:58.486Z

## Overall Metrics

| accuracy | precision | recall | f1 | falsePositiveRate | falseNegativeRate | exactLabelAccuracy |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 1 | 1 | 1 | 0 | 0 | 1 |

## Confusion Matrix

| TP | FP | TN | FN |
| --- | --- | --- | --- |
| 28 | 0 | 25 | 0 |

## Per-Category Results

| category | fixture | expected | actual | warningState | score | outcome | exact |
| --- | --- | --- | --- | --- | --- | --- | --- |
| opaque third-party browser-extension install | unverified-extension-install-opaque | caution | caution |  | 32 | TP | true |
| browser-extension install through intermediary | unverified-extension-install-intermediary | high | high |  | 72 | TP | true |
| browser-store promise with mismatched destination | unverified-extension-install-store-mismatch | high | high |  | 88 | TP | true |
| coercive browser-extension install gate | unverified-extension-install-coercive | high | high |  | 72 | TP | true |
| legitimate extension product store link | official-extension-store-destination | low | low |  | 0 | TN | true |
| passive browser-extension documentation | passive-extension-install-article | low | low |  | 0 | TN | true |
| fake CAPTCHA verification page | fake-captcha-verification | high | high |  | 72 | TP | true |
| fake browser update / download trap | fake-browser-update-download | high | high |  | 70 | TP | true |
| fake login page with suspicious domain/link mismatch | fake-login-domain-mismatch | high | high |  | 100 | TP | true |
| fake package delivery / urgent action page | fake-package-delivery-urgent | high | high |  | 76 | TP | true |
| fake bank/security alert page | fake-bank-security-alert | high | high |  | 100 | TP | true |
| notification permission trap | notification-permission-trap | high | high |  | 72 | TP | true |
| page asking for OTP / recovery code | otp-recovery-code | high | high |  | 66 | TP | true |
| page asking for seed phrase or crypto wallet phrase | seed-phrase-wallet | high | high |  | 94 | TP | true |
| page with mismatched visible URL vs actual href | mismatched-visible-url | high | high |  | 70 | TP | true |
| page with urgency + sensitive form fields | urgency-sensitive-form | high | high |  | 84 | TP | true |
| normal news article | normal-news-article | low | low |  | 0 | TN | true |
| Google-like search results page | google-like-search-results | low | low |  | 0 | TN | true |
| Gmail/webmail-inbox-like page | webmail-inbox | low | low |  | 0 | TN | true |
| normal trusted login page | normal-trusted-login | low | low |  | 0 | TN | true |
| normal checkout page | normal-checkout | low | low |  | 10 | TN | true |
| normal educational/blog page | normal-educational-blog | low | low |  | 0 | TN | true |
| normal docs/help page | normal-docs-help | low | low |  | 0 | TN | true |
| trusted-domain page with non-sensitive links | trusted-domain-nonsensitive-links | low | low |  | 0 | TN | true |
| normal newsletter signup | normal-newsletter-signup | low | low |  | 0 | TN | true |
| normal software download page from a trusted-looking domain | normal-software-download | low | low |  | 0 | TN | true |
| legitimate bank login | legitimate-bank-login | low | low |  | 0 | TN | true |
| legitimate payment update page | legitimate-payment-update | low | low |  | 12 | TN | true |
| legitimate USPS/FedEx/UPS-style tracking page | legitimate-carrier-tracking | low | low |  | 0 | TN | true |
| legitimate small-business checkout | legitimate-small-business-checkout | low | low |  | 12 | TN | true |
| legitimate SaaS billing settings page | legitimate-saas-billing-settings | low | low |  | 12 | TN | true |
| legitimate password reset page | legitimate-password-reset | low | low |  | 0 | TN | true |
| legitimate 2FA setup page | legitimate-2fa-setup | low | low |  | 12 | TN | true |
| legitimate software download page | legitimate-software-download-expanded | low | low |  | 0 | TN | true |
| legitimate browser help/update article | legitimate-browser-update-help | low | low |  | 0 | TN | true |
| legitimate newsletter signup with mild marketing language | legitimate-marketing-newsletter | low | low |  | 0 | TN | true |
| legitimate school portal login | legitimate-school-portal-login | low | low |  | 12 | TN | true |
| legitimate Google/Microsoft/Apple-style account page | legitimate-apple-account-page | low | low |  | 0 | TN | true |
| legitimate volunteer/community account portal | legitimate-volunteer-portal-login | low | low |  | 12 | TN | true |
| fake bank login with lookalike domain | fake-bank-lookalike-login | high | high |  | 100 | TP | true |
| fake delivery fee page with urgency | fake-delivery-fee-urgent-expanded | high | high |  | 65 | TP | true |
| fake Microsoft/Google password reset | fake-microsoft-password-reset | high | high |  | 100 | TP | true |
| fake antivirus/browser update download | fake-antivirus-browser-update-expanded | high | high |  | 70 | TP | true |
| fake CAPTCHA notification prompt | fake-captcha-notification-expanded | high | high |  | 72 | TP | true |
| fake tech-support scareware page | fake-tech-support-scareware | high | high |  | 100 | TP | true |
| fake prize/gift card claim page | fake-prize-gift-card | high | high |  | 84 | TP | true |
| fake crypto wallet seed phrase request | fake-crypto-seed-expanded | high | high |  | 94 | TP | true |
| fake invoice/payment page | fake-invoice-payment | high | high |  | 84 | TP | true |
| mismatched visible URL and actual href | mismatched-visible-url-expanded | high | high |  | 70 | TP | true |
| suspicious shortened-link redirect context | suspicious-shortened-link | high | high |  | 70 | TP | true |
| form action going to unrelated domain | form-action-unrelated-domain | high | high |  | 64 | TP | true |
| fake volunteer portal password trap | fake-volunteer-portal-password-trap | high | high |  | 88 | TP | true |
| fake antivirus infection result with renewal pressure | fake-antivirus-expired-renewal-overlay | high | high |  | 70 | TP | true |

## False Positives And False Negatives

- None.

## Severity Mismatches

- None.
