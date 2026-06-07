import { stripeClient } from "@/lib/stripe";

export async function POST() {
  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL || "http://localhost:3000";
  const priceId = process.env.NEXT_PUBLIC_STRIPE_PRO_PRICE_ID;
  if (!priceId) {
    return Response.json({ error: "Missing NEXT_PUBLIC_STRIPE_PRO_PRICE_ID" }, { status: 500 });
  }

  const session = await stripeClient().checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price: priceId, quantity: 1 }],
    success_url: `${siteUrl}/login?checkout=success`,
    cancel_url: `${siteUrl}/#pricing`,
    allow_promotion_codes: true
  });

  return Response.redirect(session.url || `${siteUrl}/#pricing`, 303);
}
