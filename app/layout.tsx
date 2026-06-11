import type { Metadata } from "next";
import { Analytics } from "@vercel/analytics/next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ClariFi — Think before you click",
  description: "A privacy-conscious Chrome extension that warns before risky online actions.",
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL || "https://clarifihq.com"),
  openGraph: {
    title: "ClariFi — Think before you click",
    description: "A privacy-conscious Chrome extension that warns before risky online actions.",
    url: "/",
    siteName: "ClariFi",
    type: "website"
  }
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
