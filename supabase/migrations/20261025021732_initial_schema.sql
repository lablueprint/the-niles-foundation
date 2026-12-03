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

-- Stops table
create table public.stops (
    id uuid primary key default gen_random_uuid(),
    name text not null unique check (char_length(trim(name)) between 1 and 100),
    address text check (char_length(address) <= 200),
    zip_code text not null,
    latitude double precision not null check (latitude between -90 and 90),
    longitude double precision not null check (longitude between -180 and 180),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),

    constraint stops_zip_code_check check (zip_code ~ '^\d{5}$')
);

-- ============================================
-- GRANTS
-- ============================================
-- private schmea: policies need to call is_admin()
grant usage on schema private to authenticated;

-- Stops table grants
revoke all on table public.stops from anon, authenticated;
grant select on table public.stops to anon, authenticated;
grant insert (name, address, zip_code, latitude, longitude) on table public.stops to authenticated;
grant update (name, address, zip_code, latitude, longitude) on table public.stops to authenticated;
grant delete on table public.stops to authenticated;

-- ============================================
-- FUNCTIONS
-- ============================================


/***** Private Functions *****/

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

-- Index for filtering stops by zip code
create index stops_zip_code_index on public.stops (zip_code);

-- ============================================
-- TRIGGERS
-- ============================================
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.add_user();

-- Automatically update the timestamp when a stop is updated
create trigger set_updated_at
  before update on public.stops
  for each row execute function private.set_updated_at();

-- ============================================
-- ROW LEVEL SECURITY (RLS)
-- ============================================

-- Stops: admin-only policies
alter table public.stops enable row level security;

create policy "Admins can read all stops"
on public.stops for select
to authenticated
using ((select private.is_admin()));

create policy "Admins can create stops"
on public.stops for insert
to authenticated
with check ((select private.is_admin()));

create policy "Admins can update stops"
on public.stops for update
to authenticated
using ((select private.is_admin()))
with check ((select private.is_admin()));

create policy "Admins can delete stops"
on public.stops for delete
to authenticated
using ((select private.is_admin()));