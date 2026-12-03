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
create table public.announcements (
    id uuid primary key default gen_random_uuid(),
    title text not null
        constraint announcements_title_length
        check(char_length(trim(title)) between 1 and 100),
    body text not null
        constraint announcements_body_length
        check(char_length(trim(body)) between 1 and 2000),
    link_url text
        constraint announcements_link_url_length
        check(char_length(trim(link_url)) between 1 and 500),
    starts_at timestamptz not null default now(),
    ends_at timestamptz,
    send_push boolean not null default false,
    pushed_at timestamptz,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),

    constraint announcements_ends_after_starts
        check (ends_at > starts_at)
    
);

create index announcements_starts_at_idx
    on announcements (starts_at desc);

-- ============================================
-- GRANTS
-- ============================================
-- private schmea: policies need to call is_admin()
grant usage on schema private to authenticated;

revoke all on table public.announcements from anon, authenticated;

grant select on table public.announcements to anon, authenticated;

grant insert (title, body, link_url, starts_at, ends_at, send_push),
      update (title, body, link_url, starts_at, ends_at, send_push)
   on table public.announcements to authenticated;

grant delete on table public.announcements to authenticated;



-- ============================================
-- FUNCTIONS
-- ============================================
set check_function_bodies = off;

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


-- ============================================
-- TRIGGERS
-- ============================================
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function private.add_user();

create trigger set_updated_at
  before update 
  on public.announcements
  for each row execute function private.set_updated_at();




-- ============================================
-- ROW LEVEL SECURITY (RLS)
-- ============================================
alter table public.announcements enable row level security;

create policy "anon can read live announcements"
    on public.announcements
    for select
    to anon
    using (
        starts_at <= now()
        and (ends_at is null or ends_at > now())
    );

create policy "authenticated can read live announcements, admins read all"
    on public.announcements
    for select
    to authenticated
    using (
        (select private.is_admin())
        or (
            starts_at <= now()
            and (ends_at is null or ends_at > now())
        )
    );

create policy "only admin can insert announcements"
  on public.announcements for insert
  to authenticated
  with check ((select private.is_admin()));

create policy "only admin can update announcements"
  on public.announcements for update
  to authenticated 
  using ((select private.is_admin()))
  with check ((select private.is_admin()));

create policy "only admin can delete announcements"
  on public.announcements for delete
  to authenticated
  using ((select private.is_admin()));