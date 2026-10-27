import Image from "next/image";
import type { Metadata } from "next";

// Refetch the live total at most every 5 minutes rather than on every request -
// this is a slow-moving counter, not something that needs per-request freshness.
export const revalidate = 300;

const chromeWebStoreUrl =
  process.env.NEXT_PUBLIC_CHROME_WEB_STORE_URL ||
  "https://chromewebstore.google.com/detail/clarifi/ecobdklkmhiegjfddjhimofadfodkohj";

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || "https://clarifihq.com";

export const metadata: Metadata = {
  // Overrides the layout template so the homepage keeps a clean, keyword-led
  // title instead of "... | ClariFi".
  title: "ClariFi — Scam & Phishing Protection for Chrome",
  description:
    "Free Chrome extension that catches scams before you click. ClariFi warns you about phishing logins, fake CAPTCHAs, scareware popups, fake download buttons, and unsafe payment forms.",
  alternates: { canonical: "/" },
};

const problemExamples = [
  "Fake CAPTCHA pages asking for notification permission",
  "Fake download and browser-update buttons",
  "Scareware and support-scam overlays",
  "Suspicious credential or payment forms",
  "Links that do not go where they appear to go",
  "Forced VPN, player, or extension installs"
];

const steps = [
  {
    number: "01",
    title: "Browse normally",
    body: "ClariFi stays quiet on normal pages like search results, articles, inboxes, and discussions."
  },
  {
    number: "02",
    title: "A risky moment appears",
    body: "It checks links, popups, forms, permission prompts, redirects, and downloads when they become relevant."
  },
  {
    number: "03",
    title: "Get a clear warning",
    body: "Before you click, type, download, or allow something, ClariFi explains what looks risky."
  }
];

const checks = [
  "Notification permission traps",
  "Fake downloads and updates",
  "Scareware and support popups",
  "Suspicious links and redirects",
  "Credential and payment forms",
  "Brand and destination mismatch"
];

const demoScreenshots = [
  {
    src: "/cws-screenshots/clarifi-cws-01-calm-safe-browsing-1280x800.png",
    title: "Calm browsing stays quiet",
    body: "A normal fictional marketplace page with no risky permission, payment, or download pressure."
  },
  {
    src: "/cws-screenshots/clarifi-cws-02-suspicious-login-warning-1280x800.png",
    title: "Suspicious login warning",
    body: "A credential form with account-pressure language and a mismatched collection endpoint."
  },
  {
    src: "/cws-screenshots/clarifi-cws-03-download-scareware-warning-1280x800.png",
    title: "Scareware download warning",
    body: "A fake browser update page pushing a required download."
  },
  {
    src: "/cws-screenshots/clarifi-cws-04-explainability-payment-warning-1280x800.png",
    title: "Payment warning with reasons",
    body: "A sensitive payment form where ClariFi explains the concrete risk signals."
  },
  {
    src: "/cws-screenshots/clarifi-cws-05-fake-captcha-notification-trap-1280x800.png",
    title: "Fake CAPTCHA notification trap",
    body: "A page falsely tying notification permission to human verification."
  }
];

const privacyPromises = [
  "No passwords collected",
  "No payment details collected",
  "No OTPs collected",
  "No seed phrases collected",
  "No form values collected",
  "No private messages collected",
  "No passive full-page text upload by default",
  "No raw browsing-history dashboard"
];

const tractionMetrics = [
  {
    value: "100K+",
    label: "Pages scanned",
    detail: "Protected during real-world browsing"
  },
  {
    value: "1K+",
    label: "Installs",
    detail: "Across the ClariFi community"
  },
  {
    value: "5.0",
    label: "Chrome Web Store rating",
    detail: "Five-star feedback from users"
  }
];

const reviews = [
  {
    name: "Brianna Smith",
    date: "September 30, 2026",
    dateTime: "2026-09-30",
    quote: "Love the App!"
  },
  {
    name: "Dev Katwala",
    date: "September 1, 2026",
    dateTime: "2026-09-01",
    quote: "ClariFi helped me stay safe from a scary virus that my son downloaded on his computer. Please Download."
  },
  {
    name: "Alan Chen",
    date: "August 4, 2026",
    dateTime: "2026-08-04",
    quote: "super clean - gets the job done and not intrusive at all"
  },
  {
    name: "Toms Armpits",
    date: "July 6, 2026",
    dateTime: "2026-07-06",
    quote: "ClariFi actually explains WHY links are dangerous instead of merely blocking suspicious links. This adds both a transparency and educational aspect."
  },
  {
    name: "Terrence",
    date: "July 5, 2026",
    dateTime: "2026-07-05",
    quote: "Amazing protection so far at least"
  }
];

const benchmarks = [
  {
    value: "124",
    title: "Curated scoring fixtures passing",
    body: "Local safety checks cover common risky and low-risk browsing patterns."
  },
  {
    value: "Quiet",
    title: "Passive pages stay quiet",
    body: "Normal pages and scam discussions remain Low unless a risky action becomes relevant."
  },
  {
    value: "Flagged",
    title: "High-risk moments surface",
    body: "Fake login pages, permission traps, and risky forms trigger clear warnings."
  },
  {
    value: "Careful",
    title: "Hosted domains get context",
    body: "Edge cases on shared hosts such as github.io and vercel.app are handled cautiously."
  }
];

const faqs = [
  {
    question: "Is ClariFi AI?",
    answer: "ClariFi mainly uses local risk checks and optional AI-assisted explanation when configured. It should not be treated as a magic AI scam detector."
  },
  {
    question: "Does ClariFi read everything I browse?",
    answer: "No. ClariFi is designed to focus on risky interaction moments instead of passive browsing surveillance."
  },
  {
    question: "Does it collect passwords or form values?",
    answer: "No. ClariFi should never collect passwords, payment details, OTPs, seed phrases, or form values."
  },
  {
    question: "Can ClariFi miss scams?",
    answer: "Yes. It is a beta safety layer, not guaranteed protection."
  }
];

// Structured data. The FAQ entities are generated from the same `faqs` array the
// page renders, so the markup can never drift from the visible content.
//
// Deliberately omits aggregateRating. The current rating is shown visibly and
// linked to its source, but rating counts can change independently of this page.
const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": `${siteUrl}/#organization`,
      name: "ClariFi",
      url: siteUrl,
      logo: `${siteUrl}/clarifi-logo.png`,
      email: "kasechang1@gmail.com",
    },
    {
      "@type": "WebSite",
      "@id": `${siteUrl}/#website`,
      url: siteUrl,
      name: "ClariFi",
      description:
        "Chrome extension that warns about scams, phishing, and manipulative prompts before you act.",
      publisher: { "@id": `${siteUrl}/#organization` },
      inLanguage: "en-US",
    },
    {
      "@type": "SoftwareApplication",
      "@id": `${siteUrl}/#software`,
      name: "ClariFi",
      applicationCategory: "SecurityApplication",
      applicationSubCategory: "Browser Extension",
      operatingSystem: "Chrome",
      url: siteUrl,
      downloadUrl: chromeWebStoreUrl,
      installUrl: chromeWebStoreUrl,
      softwareVersion: "0.1.45",
      description:
        "ClariFi is a Chrome extension that detects scam patterns at the moment of action. It warns about phishing login pages, fake CAPTCHA notification traps, scareware popups, fake download and browser-update buttons, suspicious redirects, and unsafe credential or payment forms.",
      featureList: checks,
      screenshot: demoScreenshots.map((shot) => `${siteUrl}${shot.src}`),
      publisher: { "@id": `${siteUrl}/#organization` },
      offers: {
        "@type": "Offer",
        price: "0",
        priceCurrency: "USD",
      },
    },
    {
      "@type": "FAQPage",
      "@id": `${siteUrl}/#faq`,
      mainEntity: faqs.map((faq) => ({
        "@type": "Question",
        name: faq.question,
        acceptedAnswer: { "@type": "Answer", text: faq.answer },
      })),
    },
  ],
};

export default async function HomePage() {
  return (
    <main>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData) }}
      />
      <Header />

      <section className="hero" id="top">
        <div className="heroCopy">
          <div className="heroMark">
            <Image className="heroLogo" src="/clarifi-logo.svg" alt="" width={66} height={66} priority />
            <span>Early access interaction-risk shield</span>
          </div>
          <h1>ClariFi explains risky web interactions before you click, allow, download, or submit.</h1>
          <p className="heroText">
            Built for students, families, and everyday internet users, ClariFi explains manipulative permission prompts, fake downloads, scareware popups, suspicious links, and sensitive forms. It is not a full antivirus.
          </p>
          <div className="heroActions">
            <a className="primaryBtn" href={chromeWebStoreUrl}>Install ClariFi</a>
            <a className="secondaryBtn" href="#benchmarks">View Benchmarks</a>
          </div>
          <p className="betaNote">Currently in beta. ClariFi may miss scams or flag safe pages.</p>
        </div>

        <div className="productDemo" aria-label="ClariFi warning shown before a risky action" data-clarifi-demo="true">
          <figure className="heroScreenshot">
            <Image
              src="/cws-screenshots/clarifi-cws-05-fake-captcha-notification-trap-1280x800.png"
              alt="ClariFi warning on a fake CAPTCHA notification permission trap demo"
              width={1280}
              height={800}
              priority
            />
            <figcaption>Real extension warning from a local, fictional demo page.</figcaption>
          </figure>
        </div>
      </section>

      <section className="trustBand" aria-label="ClariFi community milestones">
        <div className="trustIntro">
          <p className="eyebrow">Trusted in everyday browsing</p>
          <p>Growing protection, backed by real usage and Chrome Web Store feedback.</p>
        </div>
        <div className="trustMetrics">
          {tractionMetrics.map((metric) => (
            <div className="trustMetric" key={metric.label}>
              <strong>{metric.value}</strong>
              <span>{metric.label}</span>
              <small>{metric.detail}</small>
            </div>
          ))}
        </div>
      </section>

      <section className="band problemBand" id="problem">
        <div className="sectionHead wideHead">
          <p className="eyebrow">Risk hides in the next action</p>
          <h2>The manipulation often appears at the moment of action.</h2>
          <p>ClariFi stays quiet during ordinary browsing and explains the pattern when a page pushes you to click, download, sign in, grant permission, or submit sensitive information.</p>
        </div>
        <div className="exampleGrid">
          {problemExamples.map((example) => <div className="exampleItem" key={example}><span aria-hidden="true">+</span>{example}</div>)}
        </div>
      </section>

      <section className="band" id="how-it-works">
        <div className="sectionHead">
          <p className="eyebrow">How it works</p>
          <h2>Quiet until a risky interaction matters.</h2>
        </div>
        <div className="stepsGrid">
          {steps.map((step) => (
            <article className="stepCard" key={step.number}>
              <span>{step.number}</span>
              <h3>{step.title}</h3>
              <p>{step.body}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="band" id="checks">
        <div className="sectionHead">
          <p className="eyebrow">What it checks</p>
          <h2>Focused on the moments that can lead to loss.</h2>
        </div>
        <div className="checkGrid">
          {checks.map((check, index) => (
            <article className="checkCard" key={check}>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <h3>{check}</h3>
            </article>
          ))}
        </div>
      </section>

      <section className="band" id="screenshots">
        <div className="sectionHead wideHead">
          <p className="eyebrow">Demo screenshots</p>
          <h2>Real ClariFi warnings on safe fictional pages.</h2>
          <p>These screenshots use local demo pages and fictional brands so reviewers can see the actual warning experience without visiting live scam sites.</p>
        </div>
        <div className="screenshotGrid">
          {demoScreenshots.map((shot) => (
            <article className="screenshotCard" key={shot.src}>
              <Image src={shot.src} alt={shot.title} width={1280} height={800} />
              <div>
                <h3>{shot.title}</h3>
                <p>{shot.body}</p>
              </div>
            </article>
          ))}
        </div>
      </section>

      <section className="reviewsBand" id="reviews">
        <div className="reviewsInner">
          <div className="reviewsHeader">
            <div className="sectionHead">
              <p className="eyebrow lightEyebrow">Loved on the Chrome Web Store</p>
              <h2>Protection people notice. Warnings they understand.</h2>
              <p>Five-star feedback from people using ClariFi to browse with more confidence.</p>
            </div>
            <a className="reviewStoreLink" href={chromeWebStoreUrl}>See ClariFi on the Chrome Web Store <span aria-hidden="true">↗</span></a>
          </div>
          <div className="reviewGrid">
            {reviews.map((review) => (
              <article className="reviewCard" key={`${review.name}-${review.date}`}>
                <div className="reviewStars" aria-label="5 out of 5 stars">★★★★★</div>
                <blockquote>“{review.quote}”</blockquote>
                <footer>
                  <span className="reviewAvatar" aria-hidden="true">{review.name.charAt(0)}</span>
                  <div>
                    <strong>{review.name}</strong>
                    <time dateTime={review.dateTime}>{review.date}</time>
                  </div>
                </footer>
              </article>
            ))}
          </div>
          <p className="reviewNote">Reviews are quoted from the Chrome Web Store. Capitalization and wording are preserved.</p>
        </div>
      </section>

      <section className="band" id="transparency">
        <div className="sectionHead">
          <p className="eyebrow">Transparency by design</p>
          <h2>ClariFi does not visit suspicious links in your active session.</h2>
          <p>Pre-click checks use local interaction patterns, destination structure, blocklists, and hostname reputation signals without making your browser load the suspect site.</p>
        </div>
        <div className="stepsGrid">
          <article className="stepCard">
            <span>01</span>
            <h3>No hidden navigation</h3>
            <p>The candidate destination is never fetched directly merely to scan it.</p>
          </article>
          <article className="stepCard">
            <span>02</span>
            <h3>Specific evidence</h3>
            <p>Warnings explain what happened, why it is suspicious, and what to verify independently.</p>
          </article>
          <article className="stepCard">
            <span>03</span>
            <h3>Honest beta scope</h3>
            <p>ClariFi may miss threats or flag benign pages. It is not an antivirus or enterprise security replacement.</p>
          </article>
        </div>
      </section>

      <section className="privacyBand" id="privacy">
        <div className="privacyInner">
          <div className="sectionHead">
            <p className="eyebrow lightEyebrow">Privacy by design</p>
            <h2>Built to avoid creepy browsing surveillance.</h2>
            <p>ClariFi focuses on risky interaction moments. It is not designed to collect the sensitive information it helps protect.</p>
          </div>
          <div className="privacyGrid">
            {privacyPromises.map((promise) => <div className="privacyItem" key={promise}><span aria-hidden="true">✓</span>{promise}</div>)}
          </div>
        </div>
      </section>

      <section className="band" id="benchmarks">
        <div className="sectionHead">
          <p className="eyebrow">Curated beta safety checks</p>
          <h2>Measured against risky actions and false alarms.</h2>
        </div>
        <div className="benchmarkGrid">
          {benchmarks.map((benchmark) => (
            <article className="benchmarkCard" key={benchmark.title}>
              <strong>{benchmark.value}</strong>
              <h3>{benchmark.title}</h3>
              <p>{benchmark.body}</p>
            </article>
          ))}
        </div>
        <p className="methodNote">These are local test fixtures for common risk patterns, not a guarantee that ClariFi catches every scam.</p>

      </section>

      <section className="betaBand" id="beta">
        <div>
          <p className="eyebrow lightEyebrow">Beta release</p>
          <h2>Help make the warnings clearer.</h2>
          <p>ClariFi is currently in beta. It may miss scams or flag safe pages. Feedback helps improve warning quality.</p>
        </div>
        <a className="lightBtn" href={chromeWebStoreUrl}>Install ClariFi</a>
      </section>

      <section className="band" id="faq">
        <div className="sectionHead">
          <p className="eyebrow">FAQ</p>
          <h2>Clear answers, no magic claims.</h2>
        </div>
        <div className="faqList">
          {faqs.map((faq) => (
            <details key={faq.question}>
              <summary>{faq.question}</summary>
              <p>{faq.answer}</p>
            </details>
          ))}
        </div>
      </section>

      <Footer />
    </main>
  );
}

function Header() {
  return (
    <header className="siteHeader">
      <a className="brand" href="#top"><Image className="brandLogo" src="/clarifi-logo.svg" alt="" width={28} height={28} />ClariFi</a>
      <nav aria-label="Main navigation">
        <a href="#how-it-works">How it works</a>
        <a href="#checks">What it checks</a>
        <a href="#screenshots">Screenshots</a>
        <a href="#reviews">Reviews</a>
        <a href="#benchmarks">Benchmarks</a>
        <a href="/privacy">Privacy</a>
        <a href="/support">Support</a>
        <a href="#beta">Beta</a>
      </nav>
      <a className="navCta" href={chromeWebStoreUrl}>Install ClariFi</a>
    </header>
  );
}

function Footer() {
  return (
    <footer className="footer">
      <a className="brand" href="#top"><Image className="brandLogo" src="/clarifi-logo.svg" alt="" width={28} height={28} />ClariFi</a>
      <nav aria-label="Footer navigation">
        <a href="/privacy">Privacy</a>
        <a href="/support">Support</a>
        <a href="mailto:kasechang1@gmail.com">Contact</a>
        <a href={chromeWebStoreUrl}>Chrome Web Store</a>
      </nav>
      <span>© 2026 ClariFi</span>
    </footer>
  );
}
