const chromeStoreUrl = process.env.NEXT_PUBLIC_CHROME_STORE_URL || "/clarifi-extension.zip";

const features = [
  {
    label: "Core",
    title: "Pre-click interception",
    body: "Hover a link to see risk before opening it. High-risk destinations require an explicit proceed decision."
  },
  {
    label: "Core",
    title: "Credential and payment shield",
    body: "ClariFi interrupts only when the user is about to type credentials, identity data, or payment details on an untrusted page."
  },
  {
    label: "Core",
    title: "Impersonation checks",
    body: "Lookalike domains and brand language are scored against a focused bank, government, delivery, and platform target set."
  },
  {
    label: "Trust",
    title: "Transparent reasons",
    body: "Every warning includes the concrete factor behind it: hidden destination, shortener, redirect parameter, urgency, or sensitive input."
  }
];

export default function HomePage() {
  return (
    <main>
      <Header />

      <section className="hero" id="top">
        <div className="heroCopy">
          <img className="heroLogo" src="/clarifi-logo.png" alt="ClariFi logo" />
          <p className="eyebrow">Pre-click protection for high-risk moments</p>
          <h1>ClariFi stops the risky click before it becomes a loaded page.</h1>
          <p className="heroText">
            ClariFi is not a general security dashboard. It focuses on the moment loss becomes possible: opening suspicious links, entering credentials, and submitting payment or identity data.
          </p>
          <div className="heroActions">
            <a className="primaryBtn" href={chromeStoreUrl} download>Download ClariFi</a>
            <a className="secondaryBtn" href="/tester">Install steps</a>
          </div>
        </div>

        <div className="productDemo" aria-label="ClariFi extension product preview">
          <div className="browserWindow">
            <div className="browserBar"><span /><span /><span /><div>mail.example/inbox</div></div>
            <div className="fakePage">
              <p className="tiny">Message preview</p>
              <h2>Your package could not be delivered</h2>
              <p>Confirm your address and card details to release the delivery today.</p>
              <a className="fakeButton flaggedMedium" href="#">Track package now</a>
              <div className="fakeGrid">
                <div className="fakeCard flaggedHigh"><strong>Pre-click warning</strong><span>Displayed USPS text opens usps-secure-delivery.example.</span></div>
                <div className="fakeCard flaggedHigh"><strong>Input shield</strong><span>Payment and identity fields on an untrusted domain.</span></div>
              </div>
            </div>
          </div>

          <aside className="popupCard">
            <div className="popupTop"><strong>ClariFi</strong><span>High Risk</span></div>
            <div className="scoreRow"><div className="score">91</div><p>Blocked before click. Pattern classified as delivery impersonation.</p></div>
            <div className="miniRow"><b>High</b><span>Brand impersonation risk</span></div>
            <div className="miniRow"><b>High</b><span>Displayed destination mismatch</span></div>
            <div className="miniRow"><b>Med</b><span>Redirect-style URL parameter</span></div>
          </aside>
        </div>
      </section>

      <section className="band installBand" id="install">
        <div className="sectionHead">
          <p className="eyebrow">Install in minutes</p>
          <h2>Download the tester build, load it once, then ClariFi starts watching risky clicks.</h2>
        </div>
        <div className="installGrid">
          <a className="downloadPanel" href={chromeStoreUrl} download>
            <span>Tester build</span>
            <strong>Download extension zip</strong>
            <small>Current unpacked Chrome build for early testers.</small>
          </a>
          <div className="installSteps">
            <div><b>1</b><span>Download and unzip <code>clarifi-extension.zip</code>.</span></div>
            <div><b>2</b><span>Open <code>chrome://extensions</code> and turn on Developer Mode.</span></div>
            <div><b>3</b><span>Click Load unpacked and select the unzipped <code>clarifi-extension</code> folder.</span></div>
          </div>
        </div>
      </section>

      <section className="band" id="features">
        <div className="sectionHead">
          <p className="eyebrow">The product boundary</p>
          <h2>Quiet everywhere else. Aggressive only when loss is possible.</h2>
        </div>
        <div className="featureGrid">
          {features.map((feature) => (
            <article className="featureCard" key={feature.title}>
              <span className={feature.label === "Trust" ? "chip pro" : "chip free"}>{feature.label}</span>
              <h3>{feature.title}</h3>
              <p>{feature.body}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="band" id="metrics">
        <div className="sectionHead">
          <p className="eyebrow">Built to prove accuracy</p>
          <h2>ClariFi measures whether warnings are actually right.</h2>
        </div>
        <div className="metricsGrid">
          <article className="metricCard">
            <strong>Usage</strong>
            <span>Installs, active users, sessions, scans, links checked, and warnings shown.</span>
          </article>
          <article className="metricCard">
            <strong>Accuracy</strong>
            <span>Helpful warnings, false alarms, missed scams, warning type, domain, and scam category.</span>
          </article>
          <article className="metricCard">
            <strong>Impact</strong>
            <span>Potentially prevented risky actions: blocked clicks, suspicious password fields, OTP requests, payment traps, and permission traps.</span>
          </article>
        </div>
      </section>

      <section className="band" id="pricing">
        <div className="sectionHead">
          <p className="eyebrow">MVP focus</p>
          <h2>The extension earns trust by being early, narrow, and explainable.</h2>
        </div>
        <div className="pricingGrid">
          <article className="priceCard">
            <h3>Free</h3>
            <div className="price">$0</div>
            <p>For the core prevention loop.</p>
            <ul>
              <li>Hover link risk preview</li>
              <li>High-risk click interstitial</li>
              <li>Credential and payment input shield</li>
              <li>Local audit log and feedback buttons</li>
            </ul>
            <a className="secondaryBtn full" href={chromeStoreUrl}>Install tester build</a>
          </article>

          <article className="priceCard featured">
            <h3>Future Pro</h3>
            <div className="price">$4.99<span>/month</span></div>
            <p>Only after the core shield proves useful.</p>
            <ul>
              <li>Live threat feed integration</li>
              <li>Expanded impersonation database</li>
              <li>Team and family allow/deny policies</li>
              <li>Higher-volume AI explanation scans</li>
            </ul>
            <form action="/api/stripe/checkout" method="post">
              <button className="primaryBtn full" type="submit">Reserve Pro</button>
            </form>
          </article>
        </div>
      </section>

      <section className="band" id="roadmap">
        <div className="sectionHead">
          <p className="eyebrow">What got cut</p>
          <h2>No chatbot, no news feed, no generic security suite.</h2>
        </div>
        <div className="timeline">
          <div><b>1</b><span>Own pre-click interception: score the link, explain the risk, and block high-risk clicks before navigation.</span></div>
          <div><b>2</b><span>Own high-value form protection: warn at credential, payment, identity, and recovery fields on untrusted pages.</span></div>
          <div><b>3</b><span>Own impersonation detection: start with banks, government, delivery, and major account platforms.</span></div>
          <div><b>4</b><span>Only then expand feeds, Pro controls, and deeper AI explanations where they improve precision.</span></div>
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
      <nav>
        <a href="#features">Features</a>
        <a href="#pricing">Pricing</a>
        <a href="#install">Install</a>
        <a href="#metrics">Metrics</a>
        <a href="/login">Login</a>
      </nav>
      <a className="navCta" href={chromeStoreUrl} download>Download</a>
    </header>
  );
}

function Footer() {
  return (
    <footer className="footer">
      <span>ClariFi MVP</span>
      <span>Built around pre-click and sensitive-input protection</span>
    </footer>
  );
}
