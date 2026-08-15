import { supabaseAdmin } from "@/lib/supabaseAdmin";

const ALLOWED_EVENTS = new Set([
  "extension_installed",
  "protection_active",
  "popup_opened",
  "manual_rescan",
  "warning_action",
  "warning_feedback",
  "setting_changed",
]);

const ALLOWED_PARAMS = new Set(["action", "level", "risk_bucket", "setting", "value", "source", "pages_checked", "day"]);
const CLIENT_ID_PATTERN = /^[a-zA-Z0-9-]{8,120}$/;
const VERSION_PATTERN = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$/;
const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
// Matches the client-side cap in background.js. Bounding this protects the
// all-time total from a single malformed or malicious payload, and any legitimate
// day of real browsing falls well under it.
const MAX_PAGES_PER_DAY = 5000;

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function POST(request: Request) {
  const body = await request.json().catch(() => null) as Record<string, unknown> | null;
  if (!body) return response({ error: "Invalid JSON." }, 400);

  const clientId = String(body.clientId || "").trim();
  const eventType = String(body.eventType || "").trim().toLowerCase();
  const extensionVersion = String(body.extensionVersion || "").trim();
  if (!CLIENT_ID_PATTERN.test(clientId) || !ALLOWED_EVENTS.has(eventType) || !VERSION_PATTERN.test(extensionVersion)) {
    return response({ error: "Invalid telemetry event." }, 400);
  }

  const incomingParams = typeof body.params === "object" && body.params ? body.params as Record<string, unknown> : {};

  // Recorded independently of GA4 configuration below: the site-wide page-analyzed
  // total is our own product metric, not an analytics-vendor concern, so it should
  // not silently stop working just because GA4 credentials are unset.
  let pagesRecorded: number | null = null;
  if (eventType === "protection_active") {
    pagesRecorded = await recordPagesAnalyzed(clientId, incomingParams);
  }

  const measurementId = process.env.GA4_MEASUREMENT_ID;
  const apiSecret = process.env.GA4_API_SECRET;
  if (!measurementId || !apiSecret) {
    return response({ ok: true, skipped: "analytics_not_configured", pagesRecorded }, 202);
  }

  const params: Record<string, string | number> = { extension_version: extensionVersion };
  for (const [key, value] of Object.entries(incomingParams)) {
    if (ALLOWED_PARAMS.has(key)) params[key] = String(value ?? "").trim().slice(0, 80);
  }
  if (eventType !== "protection_active") {
    params.session_id = Date.now();
    params.engagement_time_msec = 1;
  }

  const gaResponse = await fetch(
    `https://www.google-analytics.com/mp/collect?measurement_id=${encodeURIComponent(measurementId)}&api_secret=${encodeURIComponent(apiSecret)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        client_id: clientId,
        consent: { ad_user_data: "DENIED", ad_personalization: "DENIED" },
        events: [{ name: eventType, params }],
      }),
      cache: "no-store",
    },
  );

  if (!gaResponse.ok) return response({ error: "Analytics provider rejected the event.", pagesRecorded }, 502);
  return response({ ok: true, pagesRecorded }, 200);
}

// Applies one closed day's page-check count toward the all-time, all-users total via
// a Supabase RPC that is idempotent on (client_id, day) - a retried or duplicate
// report for a day already recorded contributes nothing extra. Returns the new
// all-time total on success, or null if there was nothing valid to record (missing
// params, out-of-range value, or Supabase not configured/reachable) so a failure
// here never breaks the surrounding GA4 relay.
async function recordPagesAnalyzed(clientId: string, params: Record<string, unknown>): Promise<number | null> {
  const day = String(params.day || "").trim();
  const pagesChecked = Number(params.pages_checked);
  if (!DAY_PATTERN.test(day) || !Number.isFinite(pagesChecked) || pagesChecked <= 0) return null;
  const capped = Math.min(Math.round(pagesChecked), MAX_PAGES_PER_DAY);

  if (!process.env.NEXT_PUBLIC_SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) return null;

  try {
    const { data, error } = await supabaseAdmin().rpc("record_daily_pages_checked", {
      p_client_id: clientId,
      p_day: day,
      p_pages_checked: capped,
    });
    if (error) return null;
    return typeof data === "number" ? data : null;
  } catch (_) {
    return null;
  }
}

function response(body: unknown, status: number) {
  return Response.json(body, { status, headers: corsHeaders() });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Cache-Control": "no-store",
  };
}
