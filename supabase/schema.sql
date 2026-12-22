create extension if not exists pgcrypto;
create extension if not exists supabase_vault with schema vault;

create table if not exists public.admin_sessions (
  id uuid primary key default gen_random_uuid(),
  token_hash text not null unique,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

create table if not exists public.admin_login_attempts (
  ip_hash text primary key,
  window_started_at timestamptz not null,
  attempts integer not null default 0
);

create or replace function public.consume_admin_login_attempt(p_ip_hash text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  attempt_count integer;
begin
  insert into public.admin_login_attempts (ip_hash, window_started_at, attempts)
  values (p_ip_hash, now(), 1)
  on conflict (ip_hash) do update
  set attempts = case
        when public.admin_login_attempts.window_started_at < now() - interval '15 minutes' then 1
        else public.admin_login_attempts.attempts + 1
      end,
      window_started_at = case
        when public.admin_login_attempts.window_started_at < now() - interval '15 minutes' then now()
        else public.admin_login_attempts.window_started_at
      end
  returning attempts into attempt_count;
  return attempt_count <= 5;
end;
$$;

create or replace function public.verify_admin_login(p_email text, p_pin text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  configured_pin text;
begin
  if lower(btrim(coalesce(p_email, ''))) <> 'jeshonqulov555@gmail.com' or p_pin is null then
    return false;
  end if;

  select decrypted_secret
  into configured_pin
  from vault.decrypted_secrets
  where name = 'sv_admin_pin'
  limit 1;

  return configured_pin is not null and p_pin = configured_pin;
end;
$$;

create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  personal_id char(6) not null unique check (personal_id ~ '^[0-9]{6}$'),
  name text not null default '',
  email text,
  provider text not null default 'gmail',
  identity text not null default '',
  district text not null default '',
  wallet_balance bigint not null default 0 check (wallet_balance >= 0),
  bonus_coins bigint not null default 0 check (bonus_coins >= 0),
  created_at timestamptz not null default now()
);

create table if not exists public.balance_adjustments (
  id uuid primary key default gen_random_uuid(),
  personal_id char(6) not null references public.profiles(personal_id) on delete cascade,
  field text not null check (field in ('wallet_balance', 'bonus_coins')),
  amount bigint not null check (amount <> 0),
  created_at timestamptz not null default now()
);

create or replace function public.admin_adjust_balance(
  p_personal_id char(6),
  p_field text,
  p_amount bigint
)
returns setof public.profiles
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_profile public.profiles;
begin
  if p_field = 'wallet_balance' then
    update public.profiles
    set wallet_balance = wallet_balance + p_amount
    where personal_id = p_personal_id
      and wallet_balance + p_amount >= 0
    returning * into updated_profile;
  elsif p_field = 'bonus_coins' then
    update public.profiles
    set bonus_coins = bonus_coins + p_amount
    where personal_id = p_personal_id
      and bonus_coins + p_amount >= 0
    returning * into updated_profile;
  else
    raise exception 'Unsupported balance field';
  end if;

  if not found then
    return;
  end if;

  insert into public.balance_adjustments (personal_id, field, amount)
  values (p_personal_id, p_field, p_amount);
  return next updated_profile;
end;
$$;

create table if not exists public.listings (
  id uuid primary key default gen_random_uuid(),
  kind text not null check (kind in ('shop', 'auto_service', 'wedding_hall')),
  title text not null,
  owner text not null default '',
  district text not null default '',
  data jsonb not null default '{}'::jsonb,
  verified boolean not null default false,
  status text not null default 'active' check (status in ('active', 'removed')),
  created_at timestamptz not null default now()
);

create table if not exists public.posts (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  category text not null default 'other',
  title text not null,
  description text not null default '',
  district text not null default '',
  data jsonb not null default '{}'::jsonb,
  status text not null default 'active' check (status in ('active', 'removed')),
  created_at timestamptz not null default now()
);

create table if not exists public.wedding_bookings (
  id uuid primary key default gen_random_uuid(),
  listing_id uuid not null references public.listings(id) on delete cascade,
  personal_id char(6) references public.profiles(personal_id) on delete set null,
  booking_date date not null,
  slot text not null check (slot in ('morning', 'evening')),
  created_at timestamptz not null default now(),
  unique (listing_id, booking_date, slot)
);

create table if not exists public.platform_settings (
  key text primary key check (key in ('taxi_status', 'announcement')),
  value jsonb not null,
  updated_at timestamptz not null default now()
);

create table if not exists public.ai_audit_logs (
  id uuid primary key default gen_random_uuid(),
  profile_id uuid references public.profiles(id) on delete set null,
  event_type text not null,
  model text,
  input_hash text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.telegram_otp_codes (
  id uuid primary key default gen_random_uuid(),
  telegram_id text not null,
  code_hash text not null,
  expires_at timestamptz not null,
  attempts integer not null default 0 check (attempts >= 0),
  consumed_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists listings_created_at_idx on public.listings (created_at desc);
create index if not exists posts_created_at_idx on public.posts (created_at desc);
create index if not exists wedding_bookings_date_idx on public.wedding_bookings (booking_date);
create index if not exists ai_audit_logs_created_at_idx on public.ai_audit_logs (created_at desc);
create index if not exists telegram_otp_codes_identity_created_idx on public.telegram_otp_codes (telegram_id, created_at desc);
create index if not exists telegram_otp_codes_expiry_idx on public.telegram_otp_codes (expires_at);

insert into public.platform_settings (key, value)
values
  ('taxi_status', '"maintenance"'::jsonb),
  ('announcement', '""'::jsonb)
on conflict (key) do nothing;

alter table public.admin_sessions enable row level security;
alter table public.admin_login_attempts enable row level security;
alter table public.profiles enable row level security;
alter table public.balance_adjustments enable row level security;
alter table public.listings enable row level security;
alter table public.wedding_bookings enable row level security;
alter table public.platform_settings enable row level security;
alter table public.posts enable row level security;
alter table public.ai_audit_logs enable row level security;
alter table public.telegram_otp_codes enable row level security;

revoke all on public.admin_sessions, public.admin_login_attempts, public.profiles,
  public.balance_adjustments, public.listings, public.wedding_bookings,
  public.platform_settings, public.posts, public.ai_audit_logs,
  public.telegram_otp_codes from anon, authenticated;
revoke all on function public.consume_admin_login_attempt(text) from public, anon, authenticated;
grant execute on function public.consume_admin_login_attempt(text) to service_role;
revoke all on function public.verify_admin_login(text, text) from public, anon, authenticated;
grant execute on function public.verify_admin_login(text, text) to service_role;
revoke all on function public.admin_adjust_balance(char, text, bigint) from public, anon, authenticated;
grant execute on function public.admin_adjust_balance(char, text, bigint) to service_role;
