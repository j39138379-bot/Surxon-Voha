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
  forwarded_for text;
  client_ip text;
begin
  if lower(btrim(coalesce(p_email, ''))) <> 'jeshonqulov555@gmail.com' or p_pin is null then
    return false;
  end if;

  forwarded_for := coalesce(
    nullif(current_setting('request.headers', true), '')::jsonb ->> 'x-forwarded-for',
    'unknown'
  );
  client_ip := btrim(split_part(
    forwarded_for,
    ',',
    array_length(string_to_array(forwarded_for, ','), 1)
  ));
  if not public.consume_admin_login_attempt(
    encode(public.digest(coalesce(nullif(client_ip, ''), 'unknown'), 'sha256'), 'hex')
  ) then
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

alter table public.profiles
  add column if not exists is_premium boolean not null default false,
  add column if not exists plan text not null default 'FREE',
  add column if not exists is_blocked boolean not null default false;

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

alter table public.platform_settings
  drop constraint if exists platform_settings_key_check;
alter table public.platform_settings
  add constraint platform_settings_key_check check (key in (
    'taxi_status', 'announcement',
    'module_gps', 'module_music', 'module_weather', 'module_feed',
    'module_wedding', 'module_market', 'module_auto'
  ));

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

create or replace function public.admin_session_valid(p_session_token text)
returns boolean
language sql
security definer
set search_path = ''
as $$
  select p_session_token is not null and exists (
    select 1
    from public.admin_sessions
    where token_hash = encode(public.digest(p_session_token, 'sha256'), 'hex')
      and expires_at > now()
  );
$$;

create or replace function public.admin_create_session(p_email text, p_pin text)
returns text
language plpgsql
security definer
set search_path = ''
as $$
declare
  session_token text;
begin
  if not public.verify_admin_login(p_email, p_pin) then
    raise exception 'Email or PIN is incorrect.' using errcode = '28000';
  end if;

  session_token := encode(public.gen_random_bytes(32), 'hex');
  insert into public.admin_sessions (token_hash, expires_at)
  values (
    encode(public.digest(session_token, 'sha256'), 'hex'),
    now() + interval '8 hours'
  );
  return session_token;
end;
$$;

create or replace function public.admin_dashboard(p_session_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;

  return jsonb_build_object(
    'counts', jsonb_build_object(
      'users', (select count(*) from public.profiles),
      'shops', (select count(*) from public.listings where kind = 'shop' and status = 'active'),
      'autoServices', (select count(*) from public.listings where kind = 'auto_service' and status = 'active'),
      'bookings', (select count(*) from public.wedding_bookings),
      'halls', (select count(*) from public.listings where kind = 'wedding_hall' and status = 'active')
    ),
    'settings', coalesce((
      select jsonb_agg(jsonb_build_object('key', key, 'value', value))
      from public.platform_settings
    ), '[]'::jsonb)
  );
end;
$$;

create or replace function public.admin_listings(p_session_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;

  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'id', id,
      'kind', kind,
      'title', title,
      'owner', owner,
      'district', district,
      'verified', verified,
      'status', status,
      'created_at', created_at
    ) order by created_at desc)
    from public.listings
  ), '[]'::jsonb);
end;
$$;

create or replace function public.admin_listing_set_status(
  p_session_token text,
  p_id uuid,
  p_status text
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_listing public.listings;
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  if p_status not in ('active', 'removed') then
    raise exception 'Invalid listing status.';
  end if;

  update public.listings
  set status = p_status
  where id = p_id
  returning * into updated_listing;
  if not found then
    raise exception 'Listing not found.';
  end if;

  return jsonb_build_object('id', updated_listing.id, 'status', updated_listing.status);
end;
$$;

create or replace function public.admin_listing_set_verified(
  p_session_token text,
  p_id uuid,
  p_verified boolean
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_listing public.listings;
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;

  update public.listings
  set verified = p_verified
  where id = p_id and kind in ('shop', 'auto_service')
  returning * into updated_listing;
  if not found then
    raise exception 'Listing not found or verification is unavailable.';
  end if;

  return jsonb_build_object('id', updated_listing.id, 'verified', updated_listing.verified);
end;
$$;

create or replace function public.admin_listing_delete(p_session_token text, p_id uuid)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;

  delete from public.listings where id = p_id;
  if not found then
    raise exception 'Listing not found.';
  end if;
  return true;
end;
$$;

create or replace function public.admin_user_lookup(p_session_token text, p_personal_id char(6))
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  if p_personal_id is null or p_personal_id !~ '^[0-9]{6}$' then
    raise exception 'Personal ID must contain six digits.';
  end if;

  return (
    select jsonb_build_object(
      'personal_id', personal_id,
      'name', name,
      'email', email,
      'wallet_balance', wallet_balance,
      'bonus_coins', bonus_coins
    )
    from public.profiles
    where personal_id = p_personal_id
  );
end;
$$;

create or replace function public.admin_user_adjust(
  p_session_token text,
  p_personal_id char(6),
  p_field text,
  p_amount bigint
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_profile public.profiles;
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  if p_personal_id !~ '^[0-9]{6}$'
     or p_field not in ('wallet_balance', 'bonus_coins')
     or p_amount = 0 then
    raise exception 'Invalid balance adjustment.';
  end if;

  if p_field = 'wallet_balance' then
    update public.profiles
    set wallet_balance = wallet_balance + p_amount
    where personal_id = p_personal_id and wallet_balance + p_amount >= 0
    returning * into updated_profile;
  else
    update public.profiles
    set bonus_coins = bonus_coins + p_amount
    where personal_id = p_personal_id and bonus_coins + p_amount >= 0
    returning * into updated_profile;
  end if;
  if not found then
    raise exception 'User not found or balance cannot be negative.';
  end if;

  insert into public.balance_adjustments (personal_id, field, amount)
  values (p_personal_id, p_field, p_amount);
  return jsonb_build_object(
    'personal_id', updated_profile.personal_id,
    'wallet_balance', updated_profile.wallet_balance,
    'bonus_coins', updated_profile.bonus_coins
  );
end;
$$;

create or replace function public.admin_control_list_users(p_session_token text)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;

  return coalesce((
    select jsonb_agg(jsonb_build_object(
      'personal_id', personal_id,
      'name', name,
      'district', district,
      'is_premium', is_premium,
      'plan', plan,
      'is_blocked', is_blocked
    ) order by personal_id)
    from public.profiles
  ), '[]'::jsonb);
end;
$$;

create or replace function public.admin_control_set_premium(
  p_session_token text,
  p_personal_id char(6),
  p_name text default '',
  p_email text default null,
  p_provider text default 'gmail',
  p_identity text default '',
  p_district text default ''
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_profile public.profiles;
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  if p_personal_id is null or p_personal_id !~ '^[0-9]{6}$' then
    raise exception 'Personal ID must contain six digits.';
  end if;

  update public.profiles
  set is_premium = true, plan = 'VIP', bonus_coins = bonus_coins + 100
  where personal_id = p_personal_id
  returning * into updated_profile;
  if not found then
    if nullif(btrim(coalesce(p_name,'')), '') is null then return null; end if;
    insert into public.profiles (
      personal_id,name,email,provider,identity,district,is_premium,plan,bonus_coins
    ) values (
      p_personal_id,btrim(p_name),nullif(btrim(coalesce(p_email,'')), ''),
      coalesce(nullif(btrim(p_provider),''),'gmail'),coalesce(p_identity,''),
      coalesce(p_district,''),true,'VIP',100
    )
    returning * into updated_profile;
  end if;
  insert into public.balance_adjustments (personal_id,field,amount)
  values (p_personal_id,'bonus_coins',100);

  return jsonb_build_object(
    'personal_id', updated_profile.personal_id,
    'is_premium', updated_profile.is_premium,
    'plan', updated_profile.plan,
    'bonus_coins', updated_profile.bonus_coins
  );
end;
$$;

create or replace function public.admin_control_set_blocked(
  p_session_token text,
  p_personal_id char(6),
  p_is_blocked boolean,
  p_name text default '',
  p_email text default null,
  p_provider text default 'gmail',
  p_identity text default '',
  p_district text default ''
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  if p_personal_id is null or p_personal_id !~ '^[0-9]{6}$'
     or p_personal_id = '000000' or p_is_blocked is null then
    raise exception 'Invalid user block command.';
  end if;

  update public.profiles
  set is_blocked = p_is_blocked
  where personal_id = p_personal_id;
  if found then return true; end if;
  if nullif(btrim(coalesce(p_name,'')), '') is null then return false; end if;
  insert into public.profiles (
    personal_id,name,email,provider,identity,district,is_blocked
  ) values (
    p_personal_id,btrim(p_name),nullif(btrim(coalesce(p_email,'')), ''),
    coalesce(nullif(btrim(p_provider),''),'gmail'),coalesce(p_identity,''),
    coalesce(p_district,''),p_is_blocked
  );
  return true;
end;
$$;

create or replace function public.admin_setting_update(
  p_session_token text,
  p_key text,
  p_value jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  updated_setting public.platform_settings;
  value_text text;
begin
  if not public.admin_session_valid(p_session_token) then
    raise exception 'Admin session expired. Sign in again.' using errcode = '28000';
  end if;
  value_text := p_value #>> '{}';
  if p_key not in (
       'taxi_status', 'announcement',
       'module_gps', 'module_music', 'module_weather', 'module_feed',
       'module_wedding', 'module_market', 'module_auto'
     )
     or (p_key = 'taxi_status' and (
       jsonb_typeof(p_value) is distinct from 'string'
       or value_text not in ('active', 'maintenance')
     ))
     or (p_key = 'announcement' and (
       jsonb_typeof(p_value) is distinct from 'string'
       or char_length(value_text) > 240
     ))
     or (p_key like 'module_%' and jsonb_typeof(p_value) is distinct from 'boolean') then
    raise exception 'Invalid setting.';
  end if;

  insert into public.platform_settings (key, value, updated_at)
  values (p_key, p_value, now())
  on conflict (key) do update
  set value = excluded.value, updated_at = excluded.updated_at
  returning * into updated_setting;
  return jsonb_build_object('key', updated_setting.key, 'value', updated_setting.value);
end;
$$;

create or replace function public.admin_logout(p_session_token text)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
begin
  delete from public.admin_sessions
  where token_hash = encode(public.digest(coalesce(p_session_token, ''), 'sha256'), 'hex');
  return found;
end;
$$;

revoke all on function public.admin_session_valid(text) from public, anon, authenticated;
revoke all on function public.admin_create_session(text, text) from public, anon, authenticated;
revoke all on function public.admin_dashboard(text) from public, anon, authenticated;
revoke all on function public.admin_listings(text) from public, anon, authenticated;
revoke all on function public.admin_listing_set_status(text, uuid, text) from public, anon, authenticated;
revoke all on function public.admin_listing_set_verified(text, uuid, boolean) from public, anon, authenticated;
revoke all on function public.admin_listing_delete(text, uuid) from public, anon, authenticated;
revoke all on function public.admin_user_lookup(text, char) from public, anon, authenticated;
revoke all on function public.admin_user_adjust(text, char, text, bigint) from public, anon, authenticated;
revoke all on function public.admin_control_list_users(text) from public, anon, authenticated;
revoke all on function public.admin_control_set_premium(text, char, text, text, text, text, text) from public, anon, authenticated;
revoke all on function public.admin_control_set_blocked(text, char, boolean, text, text, text, text, text) from public, anon, authenticated;
revoke all on function public.admin_setting_update(text, text, jsonb) from public, anon, authenticated;
revoke all on function public.admin_logout(text) from public, anon, authenticated;
grant execute on function public.verify_admin_login(text, text) to anon, authenticated;
grant execute on function public.admin_create_session(text, text) to anon, authenticated;
grant execute on function public.admin_dashboard(text) to anon, authenticated;
grant execute on function public.admin_listings(text) to anon, authenticated;
grant execute on function public.admin_listing_set_status(text, uuid, text) to anon, authenticated;
grant execute on function public.admin_listing_set_verified(text, uuid, boolean) to anon, authenticated;
grant execute on function public.admin_listing_delete(text, uuid) to anon, authenticated;
grant execute on function public.admin_user_lookup(text, char) to anon, authenticated;
grant execute on function public.admin_user_adjust(text, char, text, bigint) to anon, authenticated;
grant execute on function public.admin_control_list_users(text) to anon, authenticated;
grant execute on function public.admin_control_set_premium(text, char, text, text, text, text, text) to anon, authenticated;
grant execute on function public.admin_control_set_blocked(text, char, boolean, text, text, text, text, text) to anon, authenticated;
grant execute on function public.admin_setting_update(text, text, jsonb) to anon, authenticated;
grant execute on function public.admin_logout(text) to anon, authenticated;
