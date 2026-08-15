import Image from "next/image";
import type { Metadata } from "next";

export const metadata: Metadata = {
  title: "Install the ClariFi Beta",
  description:
    "Step-by-step instructions for sideloading the ClariFi Chrome extension beta: download the ZIP, enable Developer mode, and load it unpacked.",
  alternates: { canonical: "/tester" },
};

const installSteps = [
  {
    title: "Download and unzip",
    body: <>Download <code>clarifi-extension.zip</code>, then unzip it to a folder on your computer.</>
  },
  {
    title: "Open Chrome Extensions",
    body: <>Go to <code>chrome://extensions</code> and switch on Developer Mode in the top-right corner.</>
  },
  {
    title: "Load the tester build",
    body: <>Select <strong>Load unpacked</strong> and choose the unzipped <code>clarifi-extension</code> folder.</>
  },
  {
    title: "Confirm it is active",
    body: <>Pin ClariFi to your toolbar, then browse normally. The extension stays quiet until a risky interaction becomes relevant.</>
  }
];

export default function TesterPage() {
  return (
    <main>
      <header className="siteHeader">
        <a className="brand" href="/"><Image className="brandLogo" src="/clarifi-logo.svg" alt="" width={28} height={28} />ClariFi</a>
        <nav aria-label="Tester page navigation">
          <a href="/#how-it-works">How it works</a>
          <a href="/#privacy">Privacy</a>
          <a href="/#faq">FAQ</a>
        </nav>
        <a className="navCta" href="/">Back home</a>
      </header>

      <section className="testerHero">
        <div className="testerIntro">
          <div className="heroMark">
            <Image className="heroLogo" src="/clarifi-logo.svg" alt="" width={66} height={66} priority />
            <span>Private beta tester build</span>
          </div>
          <p className="eyebrow">Install in a few minutes</p>
          <h1>Try ClariFi before its Chrome Web Store release.</h1>
          <p className="testerLead">
            Download the private beta, load it once in Chrome, and get clear warnings before risky links, forms, downloads, permission prompts, and redirects.
          </p>
          <div className="heroActions">
            <a className="primaryBtn testerDownload" href="/clarifi-extension.zip" download>
              Download tester build
            </a>
            <a className="secondaryBtn" href="#install-steps">View install steps</a>
          </div>
          <p className="betaNote">Currently in beta. ClariFi may miss scams or flag safe pages.</p>
        </div>

        <aside className="testerPanel" aria-label="Tester build details">
          <div className="testerPanelTop">
            <span>Chrome extension</span>
            <strong>Private beta</strong>
          </div>
          <div className="testerPanelBody">
            <p className="eyebrow">Before you install</p>
            <h2>A focused safety layer, not guaranteed protection.</h2>
            <ul className="testerChecklist">
              <li><span>✓</span>Designed to stay quiet during normal browsing</li>
              <li><span>✓</span>No passwords, payment details, or form values collected</li>
              <li><span>✓</span>Warnings explain the risky signals they find</li>
            </ul>
          </div>
        </aside>
      </section>

      <section className="testerSteps" id="install-steps">
        <div className="sectionHead">
          <p className="eyebrow">Manual Chrome install</p>
          <h2>Four steps, then browse normally.</h2>
          <p>The tester build uses Chrome&apos;s standard unpacked-extension flow while the public store listing is prepared.</p>
        </div>

        <div className="testerStepGrid">
          {installSteps.map((step, index) => (
            <article className="testerStepCard" key={step.title}>
              <span>{String(index + 1).padStart(2, "0")}</span>
              <div>
                <h3>{step.title}</h3>
                <p>{step.body}</p>
              </div>
            </article>
          ))}
        </div>

        <div className="testerHelp">
          <div>
            <strong>Keep the unzipped folder.</strong>
            <p>Chrome loads the extension from that folder, so do not delete or move it after installation.</p>
          </div>
          <a className="primaryBtn" href="/clarifi-extension.zip" download>Download ClariFi</a>
        </div>
      </section>

      <footer className="footer">
        <a className="brand" href="/"><Image className="brandLogo" src="/clarifi-logo.svg" alt="" width={28} height={28} />ClariFi</a>
        <span>A beta safety layer for risky online actions. Not guaranteed protection.</span>
      </footer>
    </main>
  );
}
