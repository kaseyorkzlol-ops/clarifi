import { getUserFromBearerToken, supabaseAdmin } from "@/lib/supabaseAdmin";

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function GET(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) return corsResponse({ domains: [] }, { status: 200 });

  const { data } = await supabaseAdmin()
    .from("personal_blocked_sites")
    .select("domain")
    .eq("user_id", user.id)
    .order("domain");

  return corsResponse({ domains: data?.map((row) => row.domain) || [] }, { status: 200 });
}

export async function POST(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) return corsResponse({ error: "Unauthorized" }, { status: 401 });

  const { domain } = await request.json();
  const normalizedDomain = String(domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  if (!normalizedDomain || !normalizedDomain.includes(".")) {
    return corsResponse({ error: "Invalid domain" }, { status: 400 });
  }

  await supabaseAdmin().from("personal_blocked_sites").upsert({
    user_id: user.id,
    domain: normalizedDomain,
    updated_at: new Date().toISOString()
  }, { onConflict: "user_id,domain" });

  return corsResponse({ ok: true, domain: normalizedDomain }, { status: 200 });
}

export async function DELETE(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) return corsResponse({ error: "Unauthorized" }, { status: 401 });

  const { domain } = await request.json();
  const normalizedDomain = String(domain || "").trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].replace(/^www\./, "");
  await supabaseAdmin()
    .from("personal_blocked_sites")
    .delete()
    .eq("user_id", user.id)
    .eq("domain", normalizedDomain);

  return corsResponse({ ok: true }, { status: 200 });
}

function corsResponse(body: unknown, init: ResponseInit) {
  return Response.json(body, {
    ...init,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      ...(init.headers || {})
    }
  });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type"
  };
}
