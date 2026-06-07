import Stripe from "stripe";
import { requireEnv } from "./env";

export function stripeClient() {
  return new Stripe(requireEnv("STRIPE_SECRET_KEY"), {
    apiVersion: "2025-02-24.acacia"
  });
}
