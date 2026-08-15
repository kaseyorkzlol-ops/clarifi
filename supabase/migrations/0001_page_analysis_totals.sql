-- All-time, all-users "pages analyzed" total.
--
-- Run this once in the Supabase SQL editor for the live project (it is not applied
-- automatically). Safe to re-run: every statement is idempotent.
--
-- Design:
--   - `site_stats` is a single-row table holding the running total.
--   - `page_analysis_daily` is a per-install, per-day ledger. Its purpose is
--     idempotency: the extension reports each closed day's count once consent
--     exists, may retry on failure, and a malicious client could replay the same
--     day repeatedly. Keying on (client_id, day) means a given install can only
--     ever contribute once per day, so the running total can only be moved by a
--     real, new, closed day of activity - never inflated by retries or replay.
--   - `record_daily_pages_checked` is the only way either table is written. It is
--     SECURITY DEFINER so the service role (the only caller - see
--     app/api/telemetry/events/route.ts) can update the total without needing
--     direct table-level UPDATE grants, and so no other key can write to it at all.

create table if not exists public.site_stats (
  id smallint primary key,
  total_pages_analyzed bigint not null default 0,
  updated_at timestamptz not null default now(),
  constraint site_stats_singleton check (id = 1)
);

-- Seed value. There is no historical per-page telemetry to recover this from: the
-- only prior "install" event path (extension_events) required a signed-in account,
-- a feature that has never been enabled, so essentially no rows exist there; and
-- real page-check counts have only ever lived in each user's own local browser
-- storage, which was never transmitted anywhere. The one real number that exists is
-- the "5,000+ pages analyzed during testing" figure already published on the
-- homepage (Kase's own dev-testing estimate) - seeding from that rather than from 0
-- keeps the total honest instead of understating a beta that has already been
-- exercised. Adjust this value before running if you have a better estimate.
insert into public.site_stats (id, total_pages_analyzed)
values (1, 5000)
on conflict (id) do nothing;

create table if not exists public.page_analysis_daily (
  client_id text not null,
  day date not null,
  pages_checked integer not null check (pages_checked >= 0 and pages_checked <= 5000),
  created_at timestamptz not null default now(),
  primary key (client_id, day)
);

create or replace function public.record_daily_pages_checked(
  p_client_id text,
  p_day date,
  p_pages_checked integer
) returns bigint
language plpgsql
security definer
set search_path = public
as $$
declare
  v_capped integer := greatest(0, least(coalesce(p_pages_checked, 0), 5000));
  v_old integer;
  v_new integer;
  v_delta integer;
  v_total bigint;
begin
  select pages_checked into v_old
    from public.page_analysis_daily
    where client_id = p_client_id and day = p_day
    for update;

  if v_old is null then
    insert into public.page_analysis_daily (client_id, day, pages_checked)
    values (p_client_id, p_day, v_capped);
    v_delta := v_capped;
  else
    -- A retried report for the same day should never add twice. Taking the greater
    -- of the two values (rather than summing) makes a repeat of the same count a
    -- no-op, while still accepting a larger, more complete count if one arrives.
    v_new := greatest(v_old, v_capped);
    if v_new <> v_old then
      update public.page_analysis_daily
        set pages_checked = v_new
        where client_id = p_client_id and day = p_day;
    end if;
    v_delta := v_new - v_old;
  end if;

  if v_delta > 0 then
    update public.site_stats
      set total_pages_analyzed = total_pages_analyzed + v_delta,
          updated_at = now()
      where id = 1
      returning total_pages_analyzed into v_total;
  else
    select total_pages_analyzed into v_total from public.site_stats where id = 1;
  end if;

  return v_total;
end;
$$;

alter table public.site_stats enable row level security;
alter table public.page_analysis_daily enable row level security;

-- The total is a public trust metric shown on the marketing site, so anyone may
-- read it. Nothing is granted for insert/update/delete on either table: all writes
-- go through the SECURITY DEFINER function above instead.
drop policy if exists "Anyone can read site stats" on public.site_stats;
create policy "Anyone can read site stats"
  on public.site_stats for select
  using (true);

grant select on public.site_stats to anon, authenticated, service_role;
grant execute on function public.record_daily_pages_checked(text, date, integer) to service_role;
