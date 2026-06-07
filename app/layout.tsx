import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ClariFi - Scam detection that explains itself",
  description: "ClariFi is a Chrome extension that highlights suspicious webpage elements and explains scam tactics before you click.",
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL || "https://clarifihq.com"),
  openGraph: {
    title: "ClariFi",
    description: "Real-time scam detection and explanation for Chrome.",
    url: "/",
    siteName: "ClariFi",
    type: "website"
  }
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
