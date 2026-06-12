create table if not exists public.profiles (
  email text primary key,
  id uuid unique references auth.users(id) on delete set null,
  plan text not null default 'free' check (plan in ('free', 'pro')),
  stripe_customer_id text,
  stripe_subscription_id text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.personal_blocked_sites (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  domain text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (user_id, domain)
);

create table if not exists public.extension_events (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  event_type text not null check (event_type in ('install', 'session', 'scan', 'link_check', 'warning', 'preclick', 'override', 'feedback', 'audit')),
  client_id text,
  url text,
  host text,
  page_type text,
  level text check (level is null or level in ('Low', 'Medium', 'High')),
  score integer check (score is null or (score >= 0 and score <= 100)),
  scam_type text,
  combination text,
  verdict text,
  warning_type text,
  interaction_mode text,
  evidence jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.domain_reputation (
  domain text primary key,
  reputation text not null check (reputation in ('trusted', 'neutral', 'suspicious', 'malicious')),
  confidence numeric(4,3) not null default 0.5 check (confidence >= 0 and confidence <= 1),
  source text not null,
  categories text[] not null default '{}',
  notes text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

alter table public.profiles enable row level security;
alter table public.personal_blocked_sites enable row level security;
alter table public.extension_events enable row level security;
alter table public.domain_reputation enable row level security;

create policy "Users can read own profile"
  on public.profiles for select
  using (auth.uid() = id or auth.email() = email);

create policy "Users can read own blocked sites"
  on public.personal_blocked_sites for select
  using (auth.uid() = user_id);

create policy "Users can insert own blocked sites"
  on public.personal_blocked_sites for insert
  with check (auth.uid() = user_id);

create policy "Users can delete own blocked sites"
  on public.personal_blocked_sites for delete
  using (auth.uid() = user_id);

create policy "Users can read own extension events"
  on public.extension_events for select
  using (auth.uid() = user_id);

create policy "Users can insert own extension events"
  on public.extension_events for insert
  with check (auth.uid() = user_id);

create index if not exists extension_events_user_created_idx
  on public.extension_events (user_id, created_at desc);

create index if not exists domain_reputation_status_idx
  on public.domain_reputation (reputation, confidence desc);

insert into public.domain_reputation (domain, reputation, confidence, source, categories, notes)
values
  ('safenotscammed.com', 'trusted', 0.950, 'ClariFi curated security-education list', array['security education'], 'Educational anti-scam publication.'),
  ('wikipedia.org', 'trusted', 0.980, 'ClariFi curated reference list', array['reference'], 'General reference and educational content.'),
  ('cisa.gov', 'trusted', 0.990, 'ClariFi curated government list', array['government','security education'], 'Official US cybersecurity guidance.'),
  ('consumer.ftc.gov', 'trusted', 0.990, 'ClariFi curated government list', array['government','consumer protection'], 'Official US consumer protection guidance.')
on conflict (domain) do update set
  reputation = excluded.reputation,
  confidence = excluded.confidence,
  source = excluded.source,
  categories = excluded.categories,
  notes = excluded.notes,
  updated_at = now();

grant select, insert, update on public.profiles to service_role;
grant select, insert, delete on public.personal_blocked_sites to service_role;
grant select, insert on public.extension_events to service_role;
grant select, insert, update, delete on public.domain_reputation to service_role;
