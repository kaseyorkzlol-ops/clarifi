import type { Metadata } from "next";
import { Analytics } from "@vercel/analytics/next";
import "./globals.css";

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || "https://clarifihq.com";

// Shared social preview. 1280x800 is slightly taller than the 1.91:1 ideal, so
// platforms letterbox it rather than crop the warning UI out of frame.
const socialImage = {
  url: "/cws-screenshots/clarifi-cws-05-fake-captcha-notification-trap-1280x800.png",
  width: 1280,
  height: 800,
  alt: "ClariFi warning a user about a fake CAPTCHA notification-permission trap.",
};

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: "ClariFi — Scam & Phishing Protection for Chrome",
    template: "%s | ClariFi",
  },
  description:
    "Free Chrome extension that catches scams before you click. ClariFi warns you about phishing logins, fake CAPTCHAs, scareware popups, fake download buttons, and unsafe payment forms.",
  applicationName: "ClariFi",
  keywords: [
    "scam detector chrome extension",
    "phishing protection",
    "anti-phishing extension",
    "fake captcha blocker",
    "scareware blocker",
    "browser security extension",
    "scam blocker",
    "fake download warning",
    "online safety for students",
    "chrome extension scam protection",
  ],
  category: "security",
  alternates: {
    canonical: "/",
  },
  openGraph: {
    title: "ClariFi — Scam & Phishing Protection for Chrome",
    description:
      "Free Chrome extension that catches scams before you click. Warns about phishing logins, fake CAPTCHAs, scareware popups, and unsafe payment forms.",
    url: "/",
    siteName: "ClariFi",
    type: "website",
    locale: "en_US",
    images: [socialImage],
  },
  twitter: {
    card: "summary_large_image",
    title: "ClariFi — Scam & Phishing Protection for Chrome",
    description:
      "Free Chrome extension that catches scams before you click. Warns about phishing logins, fake CAPTCHAs, scareware popups, and unsafe payment forms.",
    images: [socialImage.url],
  },
  icons: {
    icon: [
      { url: "/clarifi-logo.svg", type: "image/svg+xml" },
      { url: "/icon-48.png", sizes: "48x48", type: "image/png" },
      { url: "/icon-128.png", sizes: "128x128", type: "image/png" },
    ],
    apple: [{ url: "/icon-128.png", sizes: "128x128", type: "image/png" }],
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-image-preview": "large",
      "max-snippet": -1,
      "max-video-preview": -1,
    },
  },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        {children}
        <Analytics />
      </body>
    </html>
  );
}
