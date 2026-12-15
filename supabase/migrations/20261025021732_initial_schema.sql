-- ============================================
-- SCHEMAS
-- ============================================
create schema if not exists private;

-- ============================================
-- ENUMS
-- ============================================
create type public.user_role as enum (
    'rider',
    'driver',
    'admin'
);

create type public.age_range as enum (
    'under_18', 
    '18_24', 
    '25_34', 
    '35_44', 
    '45_54',
    '55_64',
    '65_plus', 
    'prefer_not_to_say'
);

create type public.income_range as enum (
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
    -- Names are trimmed by private.normalize_profile_names() before these checks run
    first_name text check (char_length(first_name) between 1 and 50) not null,
    last_name text check (char_length(last_name) between 1 and 50),
    full_name text generated always as (trim(first_name || ' ' || coalesce(last_name, ''))) stored not null,
    display_name text check (char_length(display_name) between 1 and 30),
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

-- Supabase Auth owns auth.users, so when a user changes their email there update the new address into public.profiles.
create function private.sync_user_email()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
  update public.profiles
  set email = new.email
  where id = new.id;
  return new;
end;
$$;
revoke execute on function private.sync_user_email() from public;

-- Strips spaces around names on every insert and update (sign-up and edits)
create function private.normalize_profile_names()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    new.first_name := trim(new.first_name);
    new.last_name := nullif(trim(new.last_name), '');
    new.display_name := nullif(trim(new.display_name), '');
    return new;
end;
$$;
revoke execute on function private.normalize_profile_names() from public;

create function private.enforce_profile_update_rules()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    -- If the user is not signed in (service_role, not signed in, edge functions, admin API calls)
    if (select auth.uid()) is null then
        return new;
    end if;

    -- If role has changed, you cannot change your own role and only admin can change roles
    if new.role is distinct from old.role then
        if old.id = (select auth.uid()) then
            raise exception 'You cannot change your own role';
        end if;
        if not (select private.is_admin()) then
            raise exception 'Only admins can change roles';
        end if;
    end if;

    -- Can only change role of other user, not other fields
    if old.id <> (select auth.uid()) and (
        new.first_name, new.last_name, new.display_name, new.phone,
        new.age_range, new.income_range, new.notify_announcements
    ) is distinct from (
        old.first_name, old.last_name, old.display_name, old.phone,
        old.age_range, old.income_range, old.notify_announcements
    ) then
        raise exception 'You can only change the role on another user''s profile';
    end if;

    return new;
end;
$$;
revoke execute on function private.enforce_profile_update_rules() from public;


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

create trigger on_auth_user_email_updated
  after update of email on auth.users
  for each row
  when (old.email is distinct from new.email)
  execute function private.sync_user_email();

create trigger normalize_profile_names
    before insert or update on public.profiles
    for each row execute function private.normalize_profile_names();

create trigger set_updated_at
    before update on public.profiles
    for each row execute function private.set_updated_at();

create trigger enforce_profile_update_rules
    before update on public.profiles
    for each row execute function private.enforce_profile_update_rules();

-- ============================================
-- ROW LEVEL SECURITY (RLS)
-- ============================================

revoke all on table public.driver_display_names from anon, authenticated;
grant select on table public.driver_display_names to anon, authenticated;

alter table public.profiles enable row level security;

create policy "profiles: read own row, admins read all"
on public.profiles
for select
to authenticated
using (
    id = (select auth.uid())
    or (select private.is_admin())
);

create policy "profiles: update own row, admins reach others"
on public.profiles
for update
to authenticated
using (id = (select auth.uid()) or (select private.is_admin()))
with check (id = (select auth.uid()) or (select private.is_admin()));

-- ============================================
-- VIEWS
-- ============================================
-- Allows visitors and riders to read driver's id and display name without extra info
create view public.driver_display_names
with (security_invoker = false, security_barrier = true)
as
    select id, display_name
    from public.profiles
    where role = 'driver';