import { headers } from "next/headers";
import { stripeClient } from "@/lib/stripe";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

export const dynamic = "force-dynamic";

export async function POST(request: Request) {
  const body = await request.text();
  const signature = headers().get("stripe-signature");
  const webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!signature || !webhookSecret) {
    return Response.json({ error: "Missing Stripe webhook config" }, { status: 400 });
  }

  let event;
  try {
    event = stripeClient().webhooks.constructEvent(body, signature, webhookSecret);
  } catch (error) {
    return Response.json({ error: "Invalid webhook signature", detail: String(error instanceof Error ? error.message : error) }, { status: 400 });
  }

  const supabase = supabaseAdmin();

  if (event.type === "checkout.session.completed") {
    const session = event.data.object;
    const email = session.customer_details?.email;
    if (email) {
      await supabase.from("profiles").upsert({
        email,
        plan: "pro",
        stripe_customer_id: typeof session.customer === "string" ? session.customer : null,
        stripe_subscription_id: typeof session.subscription === "string" ? session.subscription : null,
        updated_at: new Date().toISOString()
      }, { onConflict: "email" });
    }
  }

  if (event.type === "customer.subscription.deleted") {
    const subscription = event.data.object;
    await supabase.from("profiles")
      .update({ plan: "free", updated_at: new Date().toISOString() })
      .eq("stripe_subscription_id", subscription.id);
  }

  return Response.json({ received: true });
}
