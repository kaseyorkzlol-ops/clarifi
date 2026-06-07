export default function TesterPage() {
  return (
    <main>
      <header className="siteHeader">
        <a className="brand" href="/"><span>C</span>ClariFi</a>
        <nav><a href="/">Home</a><a href="/login">Login</a></nav>
      </header>

      <section className="narrowPage">
        <img className="heroLogo" src="/clarifi-logo.png" alt="ClariFi logo" />
        <p className="eyebrow">Early tester build</p>
        <h1>Try ClariFi before the Chrome Web Store listing is public.</h1>
        <p>
          Download the tester zip, unzip it, and load the folder once in Chrome. After that, ClariFi runs like a normal extension while the Chrome Web Store listing is prepared.
        </p>

        <div className="notice installNotice">
          <strong>Download first:</strong>
          <a className="primaryBtn" href="/clarifi-extension.zip" download>Download ClariFi tester zip</a>
        </div>

        <div className="steps">
          <div><b>1</b><span>Unzip <code>clarifi-extension.zip</code> so you have a folder named <code>clarifi-extension</code>.</span></div>
          <div><b>2</b><span>Open <code>chrome://extensions</code> in Chrome and turn on Developer Mode.</span></div>
          <div><b>3</b><span>Click Load unpacked and select the unzipped <code>clarifi-extension</code> folder.</span></div>
          <div><b>4</b><span>Confirm the ClariFi card shows version <code>0.1.4</code>, then test Gmail, Google Search, and the fake popup fixture.</span></div>
        </div>

        <a className="primaryBtn" href="/">Back to homepage</a>
      </section>
    </main>
  );
}
