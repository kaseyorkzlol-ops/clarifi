import type { Metadata } from "next";

// Title suffix comes from the root layout's "%s | ClariFi" template.
export const metadata: Metadata = {
  title: "Support",
  description: "Get help with ClariFi bug reports, false positives, false negatives, privacy questions, and Chrome extension support.",
  alternates: { canonical: "/support" }
};

const requestDetails = [
  "The website or domain where the warning appeared",
  "What action you were taking, such as clicking a link, submitting a form, allowing a permission, or downloading a file",
  "What ClariFi showed and whether you think the warning was correct",
  "Your Chrome version and ClariFi version if available",
  "A screenshot if possible, with passwords, private messages, payment data, and account details removed"
];

const supportTopics = [
  {
    title: "False positives",
    body: "Send the page, warning title, and why the page appears legitimate. ClariFi's goal is to stay quiet on normal browsing, search results, articles, school portals, dashboards, and notification preference pages."
  },
  {
    title: "False negatives",
    body: "Send the suspicious page, the action that should have triggered a warning, and any safe screenshot or description you can share."
  },
  {
    title: "Privacy or deletion requests",
    body: "Email the address below with the subject line Privacy Request. Include the email address or account identifier used with ClariFi beta services, if any."
  },
  {
    title: "Security reports",
    body: "If you believe ClariFi has a vulnerability, include reproduction steps and impact. Do not publicly disclose authentication tokens or private user data."
  }
];

export default function SupportPage() {
  return (
    <main>
      <section className="supportPage">
        <p className="eyebrow">ClariFi Support</p>
        <h1>Need help with ClariFi?</h1>
        <p className="supportLead">
          For bug reports, false positives, false negatives, privacy questions, deletion requests, or Chrome extension support, contact:
        </p>
        <a className="supportEmail" href="mailto:kasechang1@gmail.com">kasechang1@gmail.com</a>

        <section className="supportPanel">
          <h2>Please include</h2>
          <ul>
            {requestDetails.map((detail) => (
              <li key={detail}>{detail}</li>
            ))}
          </ul>
        </section>

        <div className="supportGrid">
          {supportTopics.map((topic) => (
            <section className="supportPanel" key={topic.title}>
              <h2>{topic.title}</h2>
              <p>{topic.body}</p>
            </section>
          ))}
        </div>

        <p className="supportNote">
          Do not send passwords, one-time codes, seed phrases, payment card numbers, private messages, or private account data. ClariFi is a beta safety layer and may miss scams or flag safe pages.
        </p>
      </section>
    </main>
  );
}
