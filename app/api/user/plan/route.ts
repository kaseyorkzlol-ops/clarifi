import { getUserFromBearerToken, supabaseAdmin } from "@/lib/supabaseAdmin";

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function GET(request: Request) {
  const user = await getUserFromBearerToken(request);
  if (!user) {
    return corsResponse({ plan: "free", authenticated: false }, { status: 200 });
  }

  const { data } = await supabaseAdmin()
    .from("profiles")
    .select("plan")
    .or(`id.eq.${user.id},email.eq.${user.email}`)
    .maybeSingle();

  return corsResponse({ plan: data?.plan || "free", authenticated: true }, { status: 200 });
}

function corsResponse(body: unknown, init: ResponseInit) {
  return Response.json(body, {
    ...init,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, OPTIONS",
      "Access-Control-Allow-Headers": "Authorization, Content-Type",
      ...(init.headers || {})
    }
  });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type"
  };
}
