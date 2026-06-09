import Image from "next/image";

const testerBuildUrl = "/tester";

const problemExamples = [
  "Fake play buttons that open download pages",
  "Fake verification pages",
  "Popups that block the screen",
  "Suspicious login forms",
  "Sketchy notification prompts",
  "Links that do not go where they appear to go"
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
  "Suspicious links",
  "Fake login pages",
  "Payment or credential forms",
  "Notification permission traps",
  "Scareware popups",
  "Forced redirects",
  "Suspicious downloads",
  "Brand impersonation",
  "Sensitive-data requests",
  "Link text/domain mismatch"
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

const benchmarks = [
  {
    value: "100/100",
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

export default function HomePage() {
  return (
    <main>
      <Header />

      <section className="hero" id="top">
        <div className="heroCopy">
          <div className="heroMark">
            <Image className="heroLogo" src="/clarifi-logo.png" alt="" width={66} height={66} priority />
            <span>Privacy-conscious Chrome extension</span>
          </div>
          <h1>Think before you click.</h1>
          <p className="heroText">
            ClariFi is a privacy-conscious Chrome extension that flags suspicious links, fake login pages, scam popups, forced redirects, permission traps, downloads, and sensitive-data requests before you interact.
          </p>
          <div className="heroActions">
            <a className="primaryBtn" href={testerBuildUrl}>Join Private Beta</a>
            <a className="secondaryBtn" href="#benchmarks">View Benchmarks</a>
          </div>
          <p className="betaNote">Currently in beta. ClariFi may miss scams or flag safe pages.</p>
        </div>

        <div className="productDemo" aria-label="ClariFi warning shown before a risky action">
          <div className="browserWindow">
            <div className="browserBar"><span /><span /><span /><div>rewards-example.com/claim</div></div>
            <div className="fakePage">
              <p className="tiny">Reward center</p>
              <h2>Your reward expires in 04:59</h2>
              <p>Confirm your account and payment details now to receive your reward.</p>
              <a className="fakeButton flaggedMedium" href="#checks">Claim reward</a>
              <div className="fakeGrid">
                <div className="fakeCard flaggedHigh"><strong>Sensitive information</strong><span>This form asks for identity and payment details.</span></div>
                <div className="fakeCard flaggedHigh"><strong>Destination mismatch</strong><span>The visible brand and destination domain do not match.</span></div>
              </div>
            </div>
          </div>

          <aside className="popupCard">
            <div className="popupTop"><strong>ClariFi</strong><span>Caution</span></div>
            <h3>Caution before you click</h3>
            <p className="popupMessage">This page is pushing a reward claim and asks for sensitive information before you interact.</p>
            <div className="miniRow"><b>01</b><span>Fake urgency timer</span></div>
            <div className="miniRow"><b>02</b><span>Sensitive-data request</span></div>
            <div className="miniRow"><b>03</b><span>Mismatched destination</span></div>
          </aside>
        </div>
      </section>

      <section className="band problemBand" id="problem">
        <div className="sectionHead wideHead">
          <p className="eyebrow">Risk hides in the next action</p>
          <h2>Scams do not always look fake.</h2>
          <p>Sometimes the risky part is the moment you are pushed to click, download, sign in, allow notifications, or enter sensitive information.</p>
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

        <aside className="tractionCallout" aria-label="Pre-rebrand ClariFi usage">
          <div>
            <p className="eyebrow">Earlier ClariFi release</p>
            <h3>Tested in the real world before the rebrand.</h3>
            <p>Pre-rebrand usage data, separate from the curated safety checks above.</p>
          </div>
          <div className="tractionStat"><strong>1,000+</strong><span>pages scanned</span></div>
          <div className="tractionStat"><strong>300+</strong><span>users</span></div>
        </aside>
      </section>

      <section className="betaBand" id="beta">
        <div>
          <p className="eyebrow lightEyebrow">Private beta</p>
          <h2>Help make the warnings clearer.</h2>
          <p>ClariFi is currently in private beta. It may miss scams or flag safe pages. Feedback helps improve warning quality.</p>
        </div>
        <a className="lightBtn" href={testerBuildUrl}>Join Private Beta</a>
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
      <a className="brand" href="#top"><span>C</span>ClariFi</a>
      <nav aria-label="Main navigation">
        <a href="#how-it-works">How it works</a>
        <a href="#checks">What it checks</a>
        <a href="#benchmarks">Benchmarks</a>
        <a href="#privacy">Privacy</a>
        <a href="#beta">Beta</a>
      </nav>
      <a className="navCta" href={testerBuildUrl}>Join Beta</a>
    </header>
  );
}

function Footer() {
  return (
    <footer className="footer">
      <a className="brand" href="#top"><span>C</span>ClariFi</a>
      <span>A beta safety layer for risky online actions. Not guaranteed protection.</span>
    </footer>
  );
}
