-- ============================================================================
--  TindaGo — Supabase schema  (run once in Supabase -> SQL Editor)
--  Stores: licenses, stores, profiles (owner + staff)
--  All mutations happen through SECURITY DEFINER functions so the anon key
--  can never read or write tables directly.
-- ============================================================================

create extension if not exists pgcrypto;

-- ----------------------------------------------------------------------------
-- 1. Settings (admin password for the key-generator app)
-- ----------------------------------------------------------------------------
create table if not exists public.app_settings (
  id                 boolean primary key default true,
  admin_password_hash text        not null,
  updated_at         timestamptz not null default now(),
  constraint app_settings_single_row check (id)
);
alter table public.app_settings enable row level security;

-- Default admin password: TindaGo-Admin-2026   (CHANGE IT, see bottom of file)
insert into public.app_settings (id, admin_password_hash)
values (true, crypt('TindaGo-Admin-2026', gen_salt('bf')))
on conflict (id) do nothing;

-- ----------------------------------------------------------------------------
-- 2. Tables
-- ----------------------------------------------------------------------------
create table if not exists public.licenses (
  id           uuid primary key default gen_random_uuid(),
  license_key  text        not null unique,
  months       integer     not null check (months between 1 and 12),
  status       text        not null default 'unused'
                           check (status in ('unused', 'reserved', 'active', 'revoked')),
  note         text,
  device_id    text,
  store_id     uuid,
  created_at   timestamptz not null default now(),
  reserved_at  timestamptz,
  activated_at timestamptz,
  expires_at   timestamptz
);
create index if not exists licenses_status_idx  on public.licenses (status);
create index if not exists licenses_expires_idx on public.licenses (expires_at);

create table if not exists public.stores (
  id         uuid primary key default gen_random_uuid(),
  license_id uuid unique references public.licenses (id) on delete set null,
  name       text        not null,
  owner_name text        not null,
  phone      text,
  email      text,
  created_at timestamptz not null default now()
);

create table if not exists public.profiles (
  id          uuid primary key references auth.users (id) on delete cascade,
  store_id    uuid references public.stores (id) on delete cascade,
  role        text        not null check (role in ('owner', 'staff')),
  full_name   text        not null,
  username    text,
  login_email text,
  active      boolean     not null default true,
  created_at  timestamptz not null default now()
);

create unique index if not exists profiles_username_unique
  on public.profiles (lower(username)) where username is not null;
create index if not exists profiles_store_idx on public.profiles (store_id);

alter table public.licenses add constraint licenses_store_fk
  foreign key (store_id) references public.stores (id) on delete set null;

-- ----------------------------------------------------------------------------
-- 3. RLS helpers  (security definer = bypass RLS, stop recursion)
-- ----------------------------------------------------------------------------
create or replace function public.my_profile()
returns public.profiles
language sql
security definer
stable
set search_path = public
as $$
  select * from public.profiles where id = auth.uid() and active limit 1;
$$;

create or replace function public.my_store_id()
returns uuid
language sql
security definer
stable
set search_path = public
as $$
  select store_id from public.profiles where id = auth.uid() and active limit 1;
$$;

alter table public.licenses enable row level security;
alter table public.stores   enable row level security;
alter table public.profiles enable row level security;

drop policy if exists stores_select      on public.stores;
drop policy if exists profiles_select    on public.profiles;

create policy stores_select on public.stores
  for select to authenticated
  using (id = public.my_store_id());

create policy profiles_select on public.profiles
  for select to authenticated
  using (store_id = public.my_store_id() or id = auth.uid());

revoke execute on function public.my_profile()  from anon;
revoke execute on function public.my_store_id() from anon;

-- ----------------------------------------------------------------------------
-- 4. Key helpers
-- ----------------------------------------------------------------------------
create or replace function public._random_license_key()
returns text
language plpgsql
volatile
set search_path = public, extensions
as $$
declare
  -- 32 chars, no 0/O/1/I  -> 256 % 32 = 0, so modulo is unbiased
  alphabet constant text := 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  bytes bytea := gen_random_bytes(12);
  out text := 'TGO';
  i integer;
begin
  for i in 0..11 loop
    if i % 4 = 0 then
      out := out || '-';
    end if;
    out := out || substr(alphabet, (get_byte(bytes, i) % length(alphabet)) + 1, 1);
  end loop;
  return out;
end;
$$;

create or replace function public._admin_ok(p_password text)
returns boolean
language sql
security definer
set search_path = public, extensions
as $$
  select exists (
    select 1 from public.app_settings
    where crypt(coalesce(p_password, ''), admin_password_hash) = admin_password_hash
  );
$$;

revoke execute on function public._random_license_key() from public, anon, authenticated;
revoke execute on function public._admin_ok(text)          from public, anon, authenticated;

-- ----------------------------------------------------------------------------
-- 5. Client app functions
-- ----------------------------------------------------------------------------

-- Validate a key and bind it to this device (idempotent).
create or replace function public.redeem_license(p_key text, p_device_id text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_key  text := upper(regexp_replace(coalesce(p_key, ''), '\s', '', 'g'));
  v_lic  public.licenses;
begin
  if length(coalesce(p_device_id, '')) < 6 then
    return jsonb_build_object('ok', false, 'error', 'This device could not be identified. Please restart the app.');
  end if;

  select * into v_lic from public.licenses where license_key = v_key for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'License key not found. Please check the key and try again.');
  end if;

  if v_lic.status = 'revoked' then
    return jsonb_build_object('ok', false, 'error', 'This license key has been revoked. Please contact support.');
  end if;

  if v_lic.status = 'active' then
    if v_lic.expires_at is not null and v_lic.expires_at < now() then
      return jsonb_build_object('ok', false, 'error', 'This license has expired. Please renew to continue.');
    end if;
    -- Already activated: this device can move on to the login screen.
    -- (The key alone never gives access to data; an account password is still needed.)
    return jsonb_build_object(
      'ok', true, 'already_active', true,
      'license_id', v_lic.id, 'key', v_lic.license_key,
      'months', v_lic.months, 'expires_at', v_lic.expires_at, 'store_id', v_lic.store_id
    );
  end if;

  if v_lic.status = 'reserved' and v_lic.device_id is not null and v_lic.device_id <> p_device_id then
    return jsonb_build_object('ok', false, 'error', 'This key is already in use on another device.');
  end if;

  update public.licenses
     set status = 'reserved',
         device_id = p_device_id,
         reserved_at = coalesce(reserved_at, now())
   where id = v_lic.id;

  return jsonb_build_object(
    'ok', true, 'already_active', false,
    'license_id', v_lic.id, 'key', v_lic.license_key,
    'months', v_lic.months, 'expires_at', null
  );
end;
$$;

-- Convert "TGO-XXXX-..." or a username into the auth email used to sign in.
create or replace function public.resolve_login(p_identifier text)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_id    text := lower(trim(coalesce(p_identifier, '')));
  v_email text;
begin
  if v_id = '' then
    return jsonb_build_object('ok', false, 'error', 'Enter your email or username.');
  end if;

  if position('@' in v_id) > 0 then
    return jsonb_build_object('ok', true, 'email', v_id);
  end if;

  select login_email into v_email
    from public.profiles
   where lower(username) = v_id
   limit 1;

  if v_email is null then
    return jsonb_build_object('ok', false, 'error', 'No account found with that username.');
  end if;
  return jsonb_build_object('ok', true, 'email', v_email);
end;
$$;

-- Called right after the owner signs up with email + password.
create or replace function public.create_owner_store(
  p_key         text,
  p_device_id   text,
  p_store_name  text,
  p_owner_name  text,
  p_phone       text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid      uuid := auth.uid();
  v_key      text := upper(regexp_replace(coalesce(p_key, ''), '\s', '', 'g'));
  v_lic      public.licenses;
  v_store_id uuid;
  v_email    text;
  v_expires  timestamptz;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'You must be signed in to create the store.');
  end if;
  if length(trim(coalesce(p_store_name, ''))) < 2 then
    return jsonb_build_object('ok', false, 'error', 'Please enter your store name.');
  end if;
  if length(trim(coalesce(p_owner_name, ''))) < 2 then
    return jsonb_build_object('ok', false, 'error', 'Please enter your full name.');
  end if;
  if exists (select 1 from public.profiles where id = v_uid) then
    return jsonb_build_object('ok', false, 'error', 'This account is already linked to a store.');
  end if;

  select * into v_lic from public.licenses where license_key = v_key for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'License key not found.');
  end if;

  if v_lic.status = 'active' then
    return jsonb_build_object('ok', false, 'error', 'This license is already linked to a store.');
  end if;
  if v_lic.status not in ('unused', 'reserved') then
    return jsonb_build_object('ok', false, 'error', 'This license can no longer be used.');
  end if;
  if v_lic.status = 'reserved' and v_lic.device_id is distinct from p_device_id then
    return jsonb_build_object('ok', false, 'error', 'This license is in use on another device.');
  end if;

  v_expires := now() + make_interval(months => v_lic.months);

  insert into public.stores (license_id, name, owner_name, phone)
  values (v_lic.id, trim(p_store_name), trim(p_owner_name), nullif(trim(coalesce(p_phone, '')), ''))
  returning id into v_store_id;

  select lower(email) into v_email from auth.users where id = v_uid;

  insert into public.profiles (id, store_id, role, full_name, username, login_email)
  values (v_uid, v_store_id, 'owner', trim(p_owner_name), v_email, v_email);

  update public.stores set email = v_email where id = v_store_id;

  update public.licenses
     set status = 'active',
         store_id = v_store_id,
         device_id = p_device_id,
         activated_at = now(),
         expires_at = v_expires
   where id = v_lic.id;

  return jsonb_build_object(
    'ok', true, 'store_id', v_store_id, 'store_name', trim(p_store_name),
    'role', 'owner', 'months', v_lic.months, 'expires_at', v_expires
  );
end;
$$;

-- Owner-only: attach a Supabase auth user (created by the app) as staff.
create or replace function public.create_staff_profile(
  p_full_name   text,
  p_username    text,
  p_login_email text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_uid      uuid := auth.uid();
  v_me       public.profiles;
  v_username text := lower(trim(coalesce(p_username, '')));
  v_email    text := lower(trim(coalesce(p_login_email, '')));
  v_staff_id uuid;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'You must be signed in.');
  end if;

  select * into v_me from public.profiles where id = v_uid and active;
  if not found or v_me.role <> 'owner' then
    return jsonb_build_object('ok', false, 'error', 'Only the store owner can add staff.');
  end if;

  if length(trim(coalesce(p_full_name, ''))) < 2 then
    return jsonb_build_object('ok', false, 'error', 'Please enter the staff full name.');
  end if;
  if v_username !~ '^[a-z0-9._]{3,24}$' then
    return jsonb_build_object('ok', false, 'error', 'Username must be 3-24 characters: letters, numbers, dot or underscore.');
  end if;
  if exists (select 1 from public.profiles where lower(username) = v_username) then
    return jsonb_build_object('ok', false, 'error', 'That username is already taken.');
  end if;

  select id into v_staff_id from auth.users where lower(email) = v_email limit 1;
  if v_staff_id is null then
    return jsonb_build_object('ok', false, 'error', 'The staff login was not created. Please try again.');
  end if;
  if exists (select 1 from public.profiles where id = v_staff_id) then
    return jsonb_build_object('ok', false, 'error', 'This staff login is already set up.');
  end if;

  insert into public.profiles (id, store_id, role, full_name, username, login_email)
  values (v_staff_id, v_me.store_id, 'staff', trim(p_full_name), v_username, v_email);

  return jsonb_build_object(
    'ok', true, 'id', v_staff_id, 'full_name', trim(p_full_name),
    'username', v_username, 'role', 'staff'
  );
end;
$$;

create or replace function public.set_staff_active(p_staff_id uuid, p_active boolean)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_me    public.profiles;
  v_staff public.profiles;
begin
  select * into v_me from public.profiles where id = auth.uid() and active;
  if not found or v_me.role <> 'owner' then
    return jsonb_build_object('ok', false, 'error', 'Only the store owner can manage staff.');
  end if;

  select * into v_staff from public.profiles where id = p_staff_id;
  if not found or v_staff.store_id <> v_me.store_id or v_staff.role <> 'staff' then
    return jsonb_build_object('ok', false, 'error', 'Staff account not found in your store.');
  end if;

  update public.profiles set active = p_active where id = p_staff_id;
  return jsonb_build_object('ok', true, 'id', p_staff_id, 'active', p_active);
end;
$$;

-- Everything the dashboard needs in one call.
create or replace function public.my_dashboard()
returns jsonb
language plpgsql
security definer
stable
set search_path = public
as $$
declare
  v_me    public.profiles;
  v_store public.stores;
  v_lic   public.licenses;
begin
  select * into v_me from public.profiles where id = auth.uid();
  if not found then
    return jsonb_build_object('ok', false, 'error', 'No store profile found for this account.');
  end if;
  if not v_me.active then
    return jsonb_build_object('ok', false, 'error', 'This account has been deactivated. Ask the owner.');
  end if;

  select * into v_store from public.stores where id = v_me.store_id;
  select * into v_lic   from public.licenses where id = v_store.license_id;

  return jsonb_build_object(
    'ok', true,
    'profile', jsonb_build_object(
      'id', v_me.id, 'full_name', v_me.full_name, 'role', v_me.role,
      'username', v_me.username, 'active', v_me.active
    ),
    'store', jsonb_build_object(
      'id', v_store.id, 'name', v_store.name, 'owner_name', v_store.owner_name,
      'phone', v_store.phone, 'email', v_store.email
    ),
    'license', jsonb_build_object(
      'key', v_lic.license_key, 'months', v_lic.months,
      'status', case when v_lic.status = 'active' and v_lic.expires_at < now() then 'expired' else v_lic.status end,
      'activated_at', v_lic.activated_at, 'expires_at', v_lic.expires_at,
      'days_left', greatest(0, ceil(extract(epoch from (v_lic.expires_at - now())) / 86400.0))::int
    ),
    'staff_count', (select count(*) from public.profiles where store_id = v_me.store_id and role = 'staff'),
    'staff_active', (select count(*) from public.profiles where store_id = v_me.store_id and role = 'staff' and active)
  );
end;
$$;

revoke execute on function public.my_dashboard() from anon;

-- ----------------------------------------------------------------------------
-- 6. Admin (key-generator) functions — password protected
-- ----------------------------------------------------------------------------
create or replace function public.admin_generate_keys(
  p_password text,
  p_months   integer,
  p_count    integer default 1,
  p_note     text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_keys text[] := '{}';
  v_key  text;
  i      integer;
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;
  if p_months is null or p_months < 1 or p_months > 12 then
    return jsonb_build_object('ok', false, 'error', 'Plan must be between 1 and 12 months.');
  end if;
  if p_count is null or p_count < 1 or p_count > 50 then
    return jsonb_build_object('ok', false, 'error', 'Generate between 1 and 50 keys at a time.');
  end if;

  for i in 1..p_count loop
    loop
      v_key := public._random_license_key();
      exit when not exists (select 1 from public.licenses where license_key = v_key);
    end loop;
    insert into public.licenses (license_key, months, note)
    values (v_key, p_months, nullif(trim(coalesce(p_note, '')), ''));
    v_keys := v_keys || v_key;
  end loop;

  return jsonb_build_object('ok', true, 'keys', to_jsonb(v_keys), 'months', p_months, 'count', p_count);
end;
$$;

create or replace function public.admin_list_keys(
  p_password text,
  p_search   text default null,
  p_limit    integer default 300
)
returns jsonb
language plpgsql
security definer
stable
set search_path = public, extensions
as $$
declare
  v_rows jsonb;
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;

  select coalesce(jsonb_agg(row_to_json(t)::jsonb order by t.created_at desc), '[]'::jsonb)
    into v_rows
    from (
      select
        l.id,
        l.license_key                                        as key,
        l.months,
        l.status,
        case when l.status = 'active' and l.expires_at < now() then 'expired'
             else l.status end                              as display_status,
        l.note,
        l.device_id,
        l.store_id,
        s.name                                              as store_name,
        l.created_at,
        l.activated_at,
        l.expires_at,
        greatest(0, ceil(extract(epoch from (l.expires_at - now())) / 86400.0))::int as days_left
      from public.licenses l
      left join public.stores s on s.id = l.store_id
      where coalesce(trim(p_search), '') = ''
         or l.license_key ilike '%' || upper(trim(p_search)) || '%'
         or coalesce(s.name, '') ilike '%' || trim(p_search) || '%'
      order by l.created_at desc
      limit least(greatest(coalesce(p_limit, 300), 1), 500)
    ) t;

  return jsonb_build_object('ok', true, 'keys', v_rows);
end;
$$;

create or replace function public.admin_key_stats(p_password text)
returns jsonb
language plpgsql
security definer
stable
set search_path = public, extensions
as $$
declare
  v jsonb;
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;

  select jsonb_build_object(
    'total',     count(*),
    'available', count(*) filter (where status = 'unused'),
    'reserved',  count(*) filter (where status = 'reserved'),
    'active',    count(*) filter (where status = 'active' and coalesce(expires_at, now()) >= now()),
    'expired',   count(*) filter (where status = 'active' and expires_at < now()),
    'revoked',   count(*) filter (where status = 'revoked')
  ) into v from public.licenses;

  return jsonb_build_object('ok', true, 'stats', v);
end;
$$;

create or replace function public.admin_revoke_key(p_password text, p_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_key text := upper(regexp_replace(coalesce(p_key, ''), '\s', '', 'g'));
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;
  update public.licenses set status = 'revoked' where license_key = v_key;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Key not found.');
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.admin_extend_key(p_password text, p_key text, p_months integer)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_key text := upper(regexp_replace(coalesce(p_key, ''), '\s', '', 'g'));
  v_lic public.licenses;
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;
  if p_months is null or p_months < 1 or p_months > 12 then
    return jsonb_build_object('ok', false, 'error', 'Extension must be between 1 and 12 months.');
  end if;

  select * into v_lic from public.licenses where license_key = v_key for update;
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Key not found.');
  end if;
  if v_lic.status = 'unused' or v_lic.status = 'reserved' then
    return jsonb_build_object('ok', false, 'error', 'This key has not been activated yet.');
  end if;
  if v_lic.status = 'revoked' then
    return jsonb_build_object('ok', false, 'error', 'Revoked keys cannot be extended.');
  end if;

  update public.licenses
     set expires_at = greatest(coalesce(expires_at, now()), now()) + make_interval(months => p_months),
         status = 'active'
   where id = v_lic.id;

  return jsonb_build_object('ok', true, 'key', v_key, 'added_months', p_months);
end;
$$;

-- Free a key stuck on a device (before the owner account was created).
create or replace function public.admin_release_device(p_password text, p_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_key text := upper(regexp_replace(coalesce(p_key, ''), '\s', '', 'g'));
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;
  update public.licenses
     set status = 'unused', device_id = null, reserved_at = null
   where license_key = v_key and status = 'reserved';
  if not found then
    return jsonb_build_object('ok', false, 'error', 'Only reserved (not yet activated) keys can be released.');
  end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- Support tool: reset a password by email or username.
create or replace function public.admin_set_password(
  p_password     text,
  p_identifier   text,
  p_new_password text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_email text := lower(trim(coalesce(p_identifier, '')));
  v_id    uuid;
begin
  if not public._admin_ok(p_password) then
    return jsonb_build_object('ok', false, 'error', 'Wrong admin password.');
  end if;
  if length(coalesce(p_new_password, '')) < 8 then
    return jsonb_build_object('ok', false, 'error', 'New password must be at least 8 characters.');
  end if;

  if position('@' in v_email) = 0 then
    select login_email into v_email from public.profiles where lower(username) = v_email limit 1;
  end if;
  if v_email is null then
    return jsonb_build_object('ok', false, 'error', 'Account not found.');
  end if;

  select id into v_id from auth.users where lower(email) = v_email limit 1;
  if v_id is null then
    return jsonb_build_object('ok', false, 'error', 'Account not found.');
  end if;

  update auth.users
     set encrypted_password = crypt(p_new_password, gen_salt('bf')),
         updated_at = now()
   where id = v_id;

  return jsonb_build_object('ok', true);
end;
$$;

-- ----------------------------------------------------------------------------
-- 7. Usage
-- ----------------------------------------------------------------------------
--   Generate 5 keys for a 1-month plan:
--     select public.admin_generate_keys('TindaGo-Admin-2026', 1, 5, 'batch-1');
--
--   Change the admin password (do this before selling!):
--     update public.app_settings
--        set admin_password_hash = crypt('YOUR-NEW-STRONG-PASSWORD', gen_salt('bf')),
--            updated_at = now()
--      where id = true;
--
--   Create a test key manually:
--     insert into public.licenses (license_key, months, note)
--     values ('TGO-TEST-TEST-TEST', 1, 'dev test');
-- ----------------------------------------------------------------------------
