import { supabaseAdmin } from "./supabaseAdmin";

// Falls back to the same figure the migration seeds site_stats with, so the
// homepage shows a consistent number even before the migration has been run
// against the live project, or if Supabase is unreachable at render time.
const FALLBACK_TOTAL_PAGES_ANALYZED = 5000;

export async function getTotalPagesAnalyzed(): Promise<number> {
  if (!process.env.NEXT_PUBLIC_SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
    return FALLBACK_TOTAL_PAGES_ANALYZED;
  }
  try {
    const { data, error } = await supabaseAdmin()
      .from("site_stats")
      .select("total_pages_analyzed")
      .eq("id", 1)
      .maybeSingle();
    if (error || !data) return FALLBACK_TOTAL_PAGES_ANALYZED;
    return Number(data.total_pages_analyzed) || FALLBACK_TOTAL_PAGES_ANALYZED;
  } catch (_) {
    return FALLBACK_TOTAL_PAGES_ANALYZED;
  }
}

// Rounds down to a clean, honest-looking magnitude for display (e.g. 12,345 -> "12,000+"),
// so the figure never implies more precision than a periodically-refreshed count has.
export function formatApproxCount(value: number): string {
  if (value < 1000) return `${Math.max(0, Math.floor(value))}+`;
  const magnitude = value < 10000 ? 100 : 1000;
  const rounded = Math.floor(value / magnitude) * magnitude;
  return `${rounded.toLocaleString("en-US")}+`;
}
