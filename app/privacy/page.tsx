import type { Metadata } from "next";
import Image from "next/image";

export const metadata: Metadata = {
  title: "ClariFi Privacy Policy",
  description: "Privacy policy for the ClariFi Chrome extension.",
  openGraph: {
    title: "ClariFi Privacy Policy",
    description: "Privacy policy for the ClariFi Chrome extension.",
    url: "/privacy",
  },
};

const protectedData = [
  "Passwords, payment details, OTPs, seed phrases, recovery phrases, and form values are not collected.",
  "Passive full-page text from inboxes, search results, social feeds, and articles is not uploaded for routine detection.",
  "Suspicious links are scored before click without navigating your active browser session to the candidate destination.",
];

const processedData = [
  "Current page URL or hostname, page type, risk score, warning category, and compact evidence labels.",
  "Localized warning evidence around risky forms, popups, permission prompts, downloads, and link mismatches.",
  "Optional account token, backend URL, Safe Browsing API key, and AI setting values that you enter in extension settings.",
];

export default function PrivacyPage() {
  return (
    <main>
      <header className="siteHeader">
        <a className="brand" href="/"><Image src="/clarifi-logo.png" alt="" width={28} height={28} />ClariFi</a>
        <nav aria-label="Privacy navigation">
          <a href="/#how-it-works">How it works</a>
          <a href="/#checks">What it checks</a>
          <a href="/#privacy">Privacy overview</a>
        </nav>
        <a className="navCta" href="/tester">Join Beta</a>
      </header>

      <section className="privacyPolicy">
        <p className="eyebrow">Privacy Policy</p>
        <h1>ClariFi Chrome extension privacy policy</h1>
        <p className="privacyDate">Effective June 19, 2026</p>
        <p className="privacyLead">
          ClariFi is a browser safety extension that warns before risky web interactions such as suspicious links,
          sensitive forms, fake permission prompts, scareware popups, and deceptive downloads. This policy explains
          what the extension processes and what it avoids collecting.
        </p>

        <section>
          <h2>Information ClariFi is designed not to collect</h2>
          <ul>
            {protectedData.map((item) => <li key={item}>{item}</li>)}
          </ul>
        </section>

        <section>
          <h2>Information processed for protection</h2>
          <ul>
            {processedData.map((item) => <li key={item}>{item}</li>)}
          </ul>
          <p>
            ClariFi stores recent scan results, preferences, settings, and feedback locally in Chrome storage.
            When a backend URL and account token are configured, ClariFi may send compact scan events and feedback
            to the configured ClariFi service for account features, custom blocklists, and accuracy metrics.
          </p>
        </section>

        <section>
          <h2>Optional external checks</h2>
          <p>
            Google Safe Browsing, domain reputation, personal blocklist, and AI explanation checks are optional or
            configuration-gated. If enabled, ClariFi sends the minimum evidence needed for the requested check, such
            as a URL or hostname and compact warning labels. AI explanation is not the primary detector and is not
            used to collect passive inbox, search-result, social-feed, or article text by default.
          </p>
        </section>

        <section>
          <h2>How information is used</h2>
          <p>
            Information is used to score interaction risk, explain warnings, remember local preferences, support
            optional account features, and improve false-positive and missed-risk feedback. ClariFi does not sell
            personal information.
          </p>
        </section>

        <section>
          <h2>Contact</h2>
          <p>
            For privacy questions or deletion requests, contact the ClariFi project owner through the support
            channel listed in the Chrome Web Store item.
          </p>
        </section>
      </section>
    </main>
  );
}
