import { getDomain } from "tldts";
import { supabaseAdmin } from "@/lib/supabaseAdmin";

type Reputation = "trusted" | "neutral" | "suspicious" | "malicious" | "unknown";

const CURATED_REPUTATION: Record<string, {
  reputation: Reputation;
  confidence: number;
  source: string;
  categories: string[];
}> = {
  "safenotscammed.com": {
    reputation: "trusted",
    confidence: 0.95,
    source: "ClariFi curated security-education list",
    categories: ["security education"],
  },
  "wikipedia.org": {
    reputation: "trusted",
    confidence: 0.98,
    source: "ClariFi curated reference list",
    categories: ["reference"],
  },
  "cisa.gov": {
    reputation: "trusted",
    confidence: 0.99,
    source: "ClariFi curated government list",
    categories: ["government", "security education"],
  },
  "consumer.ftc.gov": {
    reputation: "trusted",
    confidence: 0.99,
    source: "ClariFi curated government list",
    categories: ["government", "consumer protection"],
  },
};

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders() });
}

export async function GET(request: Request) {
  const requestedHost = new URL(request.url).searchParams.get("host") || "";
  const host = normalizeHost(requestedHost);
  if (!host) return corsResponse({ error: "Invalid hostname" }, { status: 400 });

  const registrableDomain = getDomain(host, { allowPrivateDomains: true }) || host;
  const candidates = [...new Set([host, registrableDomain])];

  try {
    const { data, error } = await supabaseAdmin()
      .from("domain_reputation")
      .select("domain,reputation,confidence,source,categories,updated_at")
      .in("domain", candidates)
      .order("confidence", { ascending: false })
      .limit(1);
    if (!error && data?.length) {
      const match = data[0];
      return reputationResponse({
        domain: match.domain,
        reputation: match.reputation as Reputation,
        confidence: Number(match.confidence || 0),
        source: match.source || "ClariFi reputation database",
        categories: Array.isArray(match.categories) ? match.categories : [],
        updatedAt: match.updated_at,
      });
    }
  } catch (_) {
    // The curated fallback keeps the endpoint useful before a database is linked.
  }

  const curated = CURATED_REPUTATION[host] || CURATED_REPUTATION[registrableDomain];
  if (curated) {
    return reputationResponse({
      domain: CURATED_REPUTATION[host] ? host : registrableDomain,
      ...curated,
      updatedAt: null,
    });
  }

  return reputationResponse({
    domain: registrableDomain,
    reputation: "unknown",
    confidence: 0,
    source: "No reputation record",
    categories: [],
    updatedAt: null,
  });
}

function normalizeHost(value: string) {
  const normalized = value.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0].split(":")[0].replace(/^www\./, "");
  if (!normalized || normalized.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(normalized)) return "";
  return normalized;
}

function reputationResponse(body: {
  domain: string;
  reputation: Reputation;
  confidence: number;
  source: string;
  categories: string[];
  updatedAt: string | null;
}) {
  return corsResponse(body, {
    status: 200,
    headers: {
      "Cache-Control": "public, s-maxage=3600, stale-while-revalidate=86400",
    },
  });
}

function corsResponse(body: unknown, init: ResponseInit) {
  return Response.json(body, {
    ...init,
    headers: {
      ...corsHeaders(),
      ...(init.headers || {}),
    },
  });
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
}
