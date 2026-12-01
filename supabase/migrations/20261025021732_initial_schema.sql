-- ============================================
-- SCHEMAS
-- ============================================
create schema if not exists private;

-- ============================================
-- ENUMS
-- ============================================

-- ============================================
-- TABLES
-- ============================================
create table public.routes (
    id uuid primary key default gen_random_uuid(),
    name text not null unique check (char_length(name) between 1 and 50),
    color text not null check (color ~* '^#([0-9a-f]{6})$'),
    is_active boolean not null default false,
    encoded_polyline text default null,
    distance_m integer check (distance_m >= 0),
    typical_duration_s integer check (typical_duration_s >= 0),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    constraint active_routes_have_path check (not is_active or encoded_polyline is not null)
);
-- ============================================
-- GRANTS
-- ============================================
-- private schmea: policies need to call is_admin()
grant usage on schema private to authenticated;

revoke all on public.routes from anon, authenticated;
grant select on public.routes to anon, authenticated;
grant insert (name, color, is_active), update (name, color, is_active) on public.routes to authenticated;


-- ============================================
-- FUNCTIONS
-- ============================================


/***** Private Functions *****/

-- public.profiles isn't created yet; skip body validation so is_admin()/is_driver() can be defined now
set check_function_bodies = off;

create function private.set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    new.updated_at := now();
    return new;
end;
$$;
revoke execute on function private.set_updated_at() from public;


create function private.is_driver()
returns boolean
language sql stable
security definer set search_path = ''
as $$
    select exists (
        select 1 from public.profiles
        where id = (select auth.uid()) and role = 'driver'
    );
$$;
revoke execute on function private.is_driver() from public;
grant execute on function private.is_driver() to authenticated;


create function private.is_admin()
returns boolean
language sql stable
security definer set search_path = ''
as $$
    select exists (
        select 1 from public.profiles
        where id = (select auth.uid()) and role = 'admin'
    );
$$;
revoke execute on function private.is_admin() from public;
grant execute on function private.is_admin() to authenticated;


create function private.add_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, email, first_name, last_name, age_range, income_range)
  values (
    new.id,
    new.email,
    new.raw_user_meta_data ->> 'first_name',
    nullif(new.raw_user_meta_data ->> 'last_name', ''),
    (new.raw_user_meta_data ->> 'age_range')::public.age_range,
    (new.raw_user_meta_data ->> 'income_range')::public.income_range
  );
  return new;
end;
$$;
revoke execute on function private.add_user() from public;


/***** Public Functions *****/


-- ============================================
-- INDEXES
-- ============================================


-- ============================================
-- TRIGGERS
-- ============================================
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.add_user();

create trigger set_updated_at
  before update on public.routes
  for each row execute function private.set_updated_at();


-- ============================================
-- ROW LEVEL SECURITY (RLS)
-- ============================================
alter table public.routes enable row level security;

-- anon: active routes only. Must not call private.is_admin(): anon has no usage on schema private.
create policy "anon can read active routes"
  on public.routes for select
  to anon
  using (is_active);

-- riders/drivers: active routes only; admins: every route
create policy "authenticated can read active routes, admins read all"
  on public.routes for select
  to authenticated
  using (is_active or (select private.is_admin()));

create policy "admins can insert routes"
  on public.routes for insert
  to authenticated
  with check ((select private.is_admin()));

create policy "admins can update routes"
  on public.routes for update
  to authenticated
  using ((select private.is_admin()))
  with check ((select private.is_admin()));
