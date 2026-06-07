const SYSTEM_PROMPT = `You are ClariFi, a pre-click and high-risk action protection assistant for a Chrome extension.
Analyze visible webpage text, URL risk, and heuristic flags. Focus only on moments where the user may click a risky link, enter credentials, enter identity data, pay, or start account recovery.
Return only JSON with this shape:
{
  "summary": "one short plain-language sentence",
  "patterns": ["2-4 concrete risk factors such as brand mismatch, hidden destination, redirect chain, urgency, or sensitive input"],
  "recommendedAction": "one concrete next step"
}
Do not act like a generic chatbot or security dashboard. Do not invent certainty. If evidence is weak, say so.`;

export async function OPTIONS() {
  return new Response(null, { status: 204, headers: corsHeaders("POST, OPTIONS") });
}

export async function POST(request: Request) {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    return corsResponse({ error: "Missing ANTHROPIC_API_KEY" }, { status: 500 });
  }

  try {
    const { url, score, flags = [], pageText = "" } = await request.json();
    const upstream = await fetch("https://api.anthropic.com/v1/messages", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-api-key": apiKey,
        "anthropic-version": "2023-06-01"
      },
      body: JSON.stringify({
        model: process.env.ANTHROPIC_MODEL || "claude-3-5-haiku-latest",
        max_tokens: 500,
        system: SYSTEM_PROMPT,
        messages: [{
          role: "user",
          content: JSON.stringify({ url, score, flags, pageText: String(pageText).slice(0, 6000) })
        }]
      })
    });

    if (!upstream.ok) {
      const detail = await upstream.text();
      return corsResponse({ error: "AI provider failed", detail: detail.slice(0, 400) }, { status: 502 });
    }

    const data = await upstream.json();
    const text = data.content?.find((item: { type: string; text?: string }) => item.type === "text")?.text || "{}";
    return corsResponse(JSON.parse(text), { status: 200 });
  } catch (error) {
    return corsResponse({ error: "Analyze failed", detail: String(error instanceof Error ? error.message : error) }, { status: 500 });
  }
}

function corsResponse(body: unknown, init: ResponseInit) {
  return Response.json(body, {
    ...init,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
      ...(init.headers || {})
    }
  });
}

function corsHeaders(methods: string) {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": methods,
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
  };
}
