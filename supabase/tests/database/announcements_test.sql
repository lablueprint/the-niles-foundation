begin;

select plan(22);

-- ============================================
-- SEED: USERS (as postgres)
-- private.add_user() trigger creates the matching public.profiles rows
-- ============================================
insert into auth.users (
    id, instance_id, aud, role, email, encrypted_password, email_confirmed_at,
    raw_app_meta_data, raw_user_meta_data, created_at, updated_at
)
values
    ('11111111-1111-1111-1111-111111111111', '00000000-0000-0000-0000-000000000000',
     'authenticated', 'authenticated', 'rider@test.com', '', now(),
     '{"provider":"email","providers":["email"]}',
     '{"first_name":"Riley","last_name":"Rider","age_range":"25-34","income_range":"25k_50k"}',
     now(), now()),
    ('22222222-2222-2222-2222-222222222222', '00000000-0000-0000-0000-000000000000',
     'authenticated', 'authenticated', 'driver@test.com', '', now(),
     '{"provider":"email","providers":["email"]}',
     '{"first_name":"Dana","last_name":"Driver","age_range":"35-44","income_range":"50k_75k"}',
     now(), now()),
    ('33333333-3333-3333-3333-333333333333', '00000000-0000-0000-0000-000000000000',
     'authenticated', 'authenticated', 'admin@test.com', '', now(),
     '{"provider":"email","providers":["email"]}',
     '{"first_name":"Avery","last_name":"Admin","age_range":"45-54","income_range":"75k_100k"}',
     now(), now());

-- Roles (rider keeps the default)
update public.profiles set role = 'driver' where id = '22222222-2222-2222-2222-222222222222';
update public.profiles set role = 'admin'  where id = '33333333-3333-3333-3333-333333333333';

-- ============================================
-- SEED: ANNOUNCEMENTS (as postgres)
-- now() is fixed for the whole transaction, so these windows are stable
-- ============================================
insert into public.announcements (id, title, body, starts_at, ends_at)
values
    ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'Live', 'Live body',
     now() - interval '1 day', now() + interval '1 day'),
    ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'Scheduled', 'Scheduled body',
     now() + interval '1 day', now() + interval '2 days'),
    ('cccccccc-cccc-cccc-cccc-cccccccccccc', 'Expired', 'Expired body',
     now() - interval '2 days', now() - interval '1 day');

  -- ============================================================
  -- anon sees only the live announcement
  -- ============================================================
  set local role anon;

  select results_eq(
    $$ select id from public.announcements
       order by id $$,
    array['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa']::uuid[],
    'anon sees only the live announcement'
  );

-- ============================================================
  -- rider sees only the live announcement
  -- ============================================================
  set local role authenticated;
  set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

  select results_eq(
    $$ select id from public.announcements
       order by id $$,
    array['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa']::uuid[],
    'rider sees only the live announcement'
  );

  -- ============================================================
  -- driver sees only the live announcement
  -- ============================================================
  set local request.jwt.claims = '{"sub": "22222222-2222-2222-2222-222222222222", "role": "authenticated"}';

  select results_eq(
    $$ select id from public.announcements
       order by id $$,
    array['aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa']::uuid[],
    'driver sees only the live announcement'
  );

  -- ============================================================
  -- admin sees all three
  -- ============================================================
  set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

  select results_eq(
    $$ select id from public.announcements
       order by id $$,
    array[
      'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
      'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
      'cccccccc-cccc-cccc-cccc-cccccccccccc'
    ]::uuid[],
    'admin sees live, scheduled and expired announcements'
  );

  -- ============================================================
  -- INSERT: with check ((select private.is_admin()))
  -- ============================================================
  set local role authenticated;
  set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

  select throws_ok(
    $$ insert into public.announcements (title, body) values ('Rider post', 'Body') $$,
    '42501',
    'new row violates row-level security policy for table "announcements"',
    'rider cannot insert announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "22222222-2222-2222-2222-222222222222", "role": "authenticated"}';

  select throws_ok(
    $$ insert into public.announcements (title, body) values ('Driver post', 'Body') $$,
    '42501',
    'new row violates row-level security policy for table "announcements"',
    'driver cannot insert announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

  select lives_ok(
    $$ insert into public.announcements (id, title, body)
       values ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'Admin post', 'Body') $$,
    'admin can insert announcements'
  );

  -- ============================================================
  -- UPDATE: using / with check ((select private.is_admin()))
  -- RLS hides the row from non-admins, so the update hits 0 rows
  -- (no error) and the row stays the same
  -- ============================================================
  set local role authenticated;
  set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

  update public.announcements set title = 'Rider edit'
   where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

  select is(
    (select title from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'),
    'Live',
    'rider cannot update announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "22222222-2222-2222-2222-222222222222", "role": "authenticated"}';

  update public.announcements set title = 'Driver edit'
   where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

  select is(
    (select title from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'),
    'Live',
    'driver cannot update announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

  update public.announcements set title = 'Admin edit'
   where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd';

  select is(
    (select title from public.announcements where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd'),
    'Admin edit',
    'admin can update announcements'
  );

  -- ============================================================
  -- DELETE: using ((select private.is_admin()))
  -- ============================================================
  set local role authenticated;
  set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

  delete from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

  select isnt_empty(
    $$ select 1 from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' $$,
    'rider cannot delete announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "22222222-2222-2222-2222-222222222222", "role": "authenticated"}';

  delete from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';

  select isnt_empty(
    $$ select 1 from public.announcements where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' $$,
    'driver cannot delete announcements'
  );

  set local role authenticated;
  set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

  delete from public.announcements where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd';

  select is_empty(
    $$ select 1 from public.announcements where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd' $$,
    'admin can delete announcements'
  );

  reset role;

  -- ============================================================
  -- GRANTS (as postgres)
  -- ============================================================

  -- anon can only SELECT
  select table_privs_are(
    'public', 'announcements', 'anon',
    array['SELECT'],
    'anon only has SELECT on announcements'
  );

  -- authenticated has SELECT and DELETE on the whole table
  -- (column-level INSERT/UPDATE are not table privileges)
  select table_privs_are(
    'public', 'announcements', 'authenticated',
    array['SELECT', 'DELETE'],
    'authenticated has SELECT and DELETE on announcements'
  );

  -- authenticated can INSERT/UPDATE exactly these 6 columns
  -- (pushed_at, created_by, id, created_at, updated_at must not appear)
  select results_eq(
    $$ select column_name::text, privilege_type::text
         from information_schema.column_privileges
        where table_schema = 'public'
          and table_name = 'announcements'
          and grantee = 'authenticated'
          and privilege_type in ('INSERT', 'UPDATE')
        order by 1, 2 $$,
    $$ values ('body', 'INSERT'),       ('body', 'UPDATE'),
              ('ends_at', 'INSERT'),    ('ends_at', 'UPDATE'),
              ('link_url', 'INSERT'),   ('link_url', 'UPDATE'),
              ('send_push', 'INSERT'),  ('send_push', 'UPDATE'),
              ('starts_at', 'INSERT'),  ('starts_at', 'UPDATE'),
              ('title', 'INSERT'),      ('title', 'UPDATE') $$,
    'authenticated can insert/update only the editable columns'
  );

  -- anon cannot INSERT/UPDATE any column
  select is_empty(
    $$ select 1
         from information_schema.column_privileges
        where table_schema = 'public'
          and table_name = 'announcements'
          and grantee = 'anon'
          and privilege_type in ('INSERT', 'UPDATE') $$,
    'anon cannot insert or update any column'
  );

  -- even an admin cannot write pushed_at
  -- (admin passes RLS, so only the grant can block it)
  set local role authenticated;
  set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

  select throws_ok(
    $$ insert into public.announcements (title, body, pushed_at)
       values ('Push', 'Body', now()) $$,
    '42501',
    'permission denied for table announcements',
    'authenticated cannot insert pushed_at'
  );

  select throws_ok(
    $$ update public.announcements set pushed_at = now()
        where id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' $$,
    '42501',
    'permission denied for table announcements',
    'authenticated cannot update pushed_at'
  );

  reset role;

  select * from finish();
  rollback;