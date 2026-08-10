const ALLOWED_EVENTS = new Set([
  "protection_active",
  "popup_opened",
  "manual_rescan",
  "warning_action",
  "warning_feedback",
  "setting_changed",
]);

const ALLOWED_PARAMS = new Set(["action", "level", "risk_bucket", "setting", "value", "source"]);
const CLIENT_ID_PATTERN = /^[a-zA-Z0-9-]{8,120}$/;
const VERSION_PATTERN = /^\d{1,4}\.\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$/;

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

  const measurementId = process.env.GA4_MEASUREMENT_ID;
  const apiSecret = process.env.GA4_API_SECRET;
  if (!measurementId || !apiSecret) return response({ ok: true, skipped: "analytics_not_configured" }, 202);

  const incomingParams = typeof body.params === "object" && body.params ? body.params as Record<string, unknown> : {};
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

  if (!gaResponse.ok) return response({ error: "Analytics provider rejected the event." }, 502);
  return response({ ok: true }, 200);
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
