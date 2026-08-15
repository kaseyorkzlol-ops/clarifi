import Image from "next/image";
import type { Metadata } from "next";

// Account stub with no public content - keep it out of the index so it does not
// compete with the homepage or waste crawl budget. Mirrored in robots.ts.
export const metadata: Metadata = {
  title: "Account",
  description: "Sign in to manage your ClariFi account.",
  robots: { index: false, follow: false },
};

export default function LoginPage() {
  return (
    <main>
      <header className="siteHeader">
        <a className="brand" href="/"><Image className="brandLogo" src="/clarifi-logo.svg" alt="" width={28} height={28} />ClariFi</a>
        <nav><a href="/">Home</a><a href="/tester">Tester build</a></nav>
      </header>

      <section className="narrowPage">
        <p className="eyebrow">Account access</p>
        <h1>ClariFi accounts are for Pro features.</h1>
        <p>
          The free extension works without an account. Pro accounts will unlock AI usage, personal blocked sites, and future personalization.
        </p>
        <div className="notice">
          Supabase auth UI is intentionally left as the next integration step. The backend routes already expect Supabase user tokens.
        </div>
        <form action="/api/stripe/checkout" method="post">
          <button className="primaryBtn" type="submit">Upgrade to Pro</button>
        </form>
      </section>
    </main>
  );
}
