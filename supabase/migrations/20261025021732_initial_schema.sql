-- ============================================
-- SCHEMAS
-- ============================================
create schema if not exists private;

-- ============================================
-- ENUMS
-- ============================================
create type user_role as enum (
    'rider',
    'driver',
    'admin'
);

create type age_range as enum (
    'under_18', 
    '18_24', 
    '25_34', 
    '35_44', 
    '45_54',
    '55_64',
    '65_plus', 
    'prefer_not_to_say'
);

create type income_range as enum (
    'under_15000', 
    '15000_24999', 
    '25000_34999', 
    '35000_49999', 
    '50000_74999', 
    '75000_99999', 
    '100000_plus', 
    'prefer_not_to_say'
);


-- ============================================
-- TABLES
-- ============================================
create table public.profiles (
    id uuid primary key references auth.users (id) on delete cascade not null,
    role public.user_role default 'rider' not null,
    first_name text check (char_length(trim(first_name)) between 1 and 50) not null,
    last_name text check (char_length(last_name) <= 50),
    full_name text generated always as (trim(first_name || ' ' || coalesce(last_name, ''))) stored not null,
    display_name text check (char_length(trim(display_name)) between 1 and 30),
    email text not null,
    phone text check (phone ~ '^\+[1-9][0-9]{1,14}$'),
    age_range public.age_range not null,
    income_range public.income_range not null,
    notify_announcements boolean default true not null,
    created_at timestamptz default now() not null,
    updated_at timestamptz default now() not null
);

-- ============================================
-- GRANTS
-- ============================================
-- private schmea: policies need to call is_admin()
grant usage on schema private to authenticated;

revoke all on table public.profiles from anon, authenticated;

grant select on table public.profiles to authenticated;
grant update (
    first_name, 
    last_name, 
    display_name, 
    phone, 
    age_range, 
    income_range, 
    notify_announcements,
    role 
) on table public.profiles to authenticated;

revoke all on table public.driver_profiles from anon, authenticated;
grant select on table public.driver_prifiles to anon, authenticated;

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

create function public.set_user_role(target_id uuid, new_role public.user_role)
returns void
language plpgsql
security definer set search_path = ''
as $$
begin
    -- Only admins can change roles
    if not (select private.is_admin()) then
        raise exception 'Only admins can change roles';
    end if;

    -- Nobody can change their own role (including admins)
    if target_id = (select auth.uid()) then
        raise exception 'You cannot change your own role';
    end if;

    update public.profiles
    set role = new_role
    where id = target_id;
end;
$$;
revoke execute on function public.set_user_role(uuid, public.user_role) from public, anon;
grant execute on function public.set_user_role(uuid, public.user_role) to authenticated;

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
    before update on public.profiles
    for each row execute function private.set_updated_at();


-- ============================================
-- ROW LEVEL SECURITY (RLS)
-- ============================================

-- Allows visitors and riders to read driver's id and display name without extra info
create view public.driver_profiles
with (security_invoker = false)
as 
    select id, display_name
    from public.driver_profiles
    where role = 'driver';

alter table public.profiles enable row level security;


create policy "profiles: read own row, admins read all"
on public.profiles
for select
to authenticated
using (
    id = (select auth.uid())
    or (select private.is_admin())
);

create policy "profiles: update own row, except for role"
on public.profiles
for update
to authenticated
using (id = (select auth.uid()))
with check (
    id = (select auth.uid())
    and role = (select p.role from public.profiles p where p.id = (select auth.uid()))
);

create policy "profiles: admins change others' role only"
on public.profiles for update to authenticated
using ((select private.is_admin()) and id <> (select auth.uid()))
with check (
    (select private.is_admin())
    and id <> (select auth.uid())
    and (first_name, last_name, display_name, phone, age_range, income_range, notify_announcements)
        is not distinct from
        (select p.first_name, p.last_name, p.display_name, p.phone, p.age_range, p.income_range, p.notify_announcements
         from public.profiles p where p.id = profiles.id)
);

