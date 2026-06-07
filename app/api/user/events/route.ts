import { getUserFromBearerToken, supabaseAdmin } from "@/lib/supabaseAdmin";

const ALLOWED_EVENT_TYPES = new Set(["install", "session", "scan", "link_check", "warning", "preclick", "override", "feedback", "audit"]);
const ALLOWED_LEVELS = new Set(["Low", "Medium", "High"]);

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function GET(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) return corsResponse({ events: [], summary: null }, { status: 200 });

  const url = new URL(request.url);
  if (url.searchParams.get("summary") === "1") {
    return corsResponse(await loadSummary(user.id), { status: 200 });
  }

  const { data, error } = await supabaseAdmin()
    .from("extension_events")
    .select("id,event_type,client_id,url,host,page_type,level,score,scam_type,combination,verdict,warning_type,interaction_mode,evidence,created_at")
    .eq("user_id", user.id)
    .order("created_at", { ascending: false })
    .limit(100);

  if (error) return corsResponse({ error: "Could not load events." }, { status: 500 });
  return corsResponse({ events: data || [] }, { status: 200 });
}

export async function POST(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) return corsResponse({ error: "Unauthorized" }, { status: 401 });

  const body = await request.json().catch(() => ({}));
  const eventType = cleanEventType(body.eventType || body.event_type);
  const level = cleanLevel(body.level);
  const score = Number.isFinite(body.score) ? Math.max(0, Math.min(100, Math.round(body.score))) : null;
  const url = cleanText(body.url, 2048);
  const host = cleanHost(body.host || hostFromUrl(url));
  const evidence = Array.isArray(body.evidence)
    ? body.evidence.slice(0, 8).map(cleanEvidence)
    : [];

  const { error } = await supabaseAdmin().from("extension_events").insert({
    user_id: user.id,
    event_type: eventType,
    client_id: cleanText(body.clientId || body.client_id, 120),
    url,
    host,
    page_type: cleanText(body.pageType || body.page_type, 80),
    level,
    score,
    scam_type: cleanText(body.scamType || body.scam_type, 120),
    combination: cleanText(body.combination, 160),
    verdict: cleanText(body.verdict, 80),
    warning_type: cleanText(body.warningType || body.warning_type, 120),
    interaction_mode: cleanText(body.interactionMode || body.interaction_mode, 80),
    evidence,
  });

  if (error) return corsResponse({ error: "Could not sync event." }, { status: 500 });
  return corsResponse({ ok: true }, { status: 200 });
}

async function loadSummary(userId: string) {
  const since7 = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000).toISOString();
  const since1 = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const { data, error } = await supabaseAdmin()
    .from("extension_events")
    .select("event_type,client_id,level,score,scam_type,verdict,warning_type,host,created_at")
    .eq("user_id", userId)
    .gte("created_at", since7)
    .limit(5000);

  if (error) return { error: "Could not load metrics summary." };
  const events = data || [];
  const daily = events.filter((event) => new Date(event.created_at).getTime() >= new Date(since1).getTime());
  const feedback = events.filter((event) => event.event_type === "feedback");
  const warningEvents = events.filter((event) => ["warning", "preclick"].includes(event.event_type) || event.level === "High" || event.level === "Medium");
  const falsePositives = feedback.filter((event) => ["safe", "false_positive", "false alarm"].includes(String(event.verdict || "").toLowerCase())).length;
  const falseNegatives = feedback.filter((event) => ["missed_scam", "missed scam"].includes(String(event.verdict || "").toLowerCase())).length;
  const helpful = feedback.filter((event) => ["helpful", "scam", "true_positive"].includes(String(event.verdict || "").toLowerCase())).length;

  return {
    window: "7d",
    dau: new Set(daily.map((event) => event.client_id).filter(Boolean)).size,
    wau: new Set(events.map((event) => event.client_id).filter(Boolean)).size,
    sessions: events.filter((event) => event.event_type === "session").length,
    scans: events.filter((event) => event.event_type === "scan").length,
    linksChecked: events.filter((event) => event.event_type === "link_check").length,
    warningsShown: warningEvents.length,
    feedback: {
      total: feedback.length,
      falsePositives,
      falseNegatives,
      helpful,
    },
    topScamTypes: topCounts(warningEvents.map((event) => event.scam_type).filter(Boolean)),
    topWarningTypes: topCounts(warningEvents.map((event) => event.warning_type).filter(Boolean)),
    topDomains: topCounts(warningEvents.map((event) => event.host).filter(Boolean)),
  };
}

function topCounts(values: string[]) {
  const counts = new Map<string, number>();
  values.forEach((value) => counts.set(value, (counts.get(value) || 0) + 1));
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 8)
    .map(([label, count]) => ({ label, count }));
}

function cleanEventType(value: unknown) {
  const eventType = String(value || "scan").trim().toLowerCase();
  return ALLOWED_EVENT_TYPES.has(eventType) ? eventType : "audit";
}

function cleanLevel(value: unknown) {
  const level = String(value || "").trim();
  return ALLOWED_LEVELS.has(level) ? level : null;
}

function cleanText(value: unknown, maxLength: number) {
  return String(value || "").trim().slice(0, maxLength);
}

function cleanHost(value: unknown) {
  return cleanText(value, 255).toLowerCase().replace(/^www\./, "");
}

function cleanEvidence(value: unknown) {
  const item = typeof value === "object" && value ? value as Record<string, unknown> : {};
  return {
    type: cleanText(item.type, 80),
    level: cleanText(item.level, 40),
    label: cleanText(item.label, 120),
    detail: cleanText(item.detail, 360),
    source: cleanText(item.source, 120),
  };
}

function hostFromUrl(url: string) {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

function corsResponse(body: unknown, init: ResponseInit) {
  return Response.json(body, {
    ...init,
    headers: {
      ...corsHeaders(),
      ...(init.headers || {})
    }
  });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type"
  };
}
