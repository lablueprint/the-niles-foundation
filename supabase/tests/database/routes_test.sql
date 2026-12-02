begin;
select plan(29);

-- ============================================
-- SETUP (as postgres)
-- ============================================
-- Seeds an admin, a rider, and a driver, plus one active route (with a polyline) and one inactive route.
insert into auth.users (id, email, raw_user_meta_data) values
  ('00000000-0000-0000-0000-00000000000a', 'admin@test.com',
   '{"first_name": "Ada", "last_name": "Admin", "age_range": "25_34", "income_range": "prefer_not_to_say"}'),
  ('00000000-0000-0000-0000-00000000000b', 'rider@test.com',
   '{"first_name": "Riley", "last_name": "Rider", "age_range": "18_24", "income_range": "prefer_not_to_say"}'),
  ('00000000-0000-0000-0000-00000000000c', 'driver@test.com',
   '{"first_name": "Drew", "last_name": "Driver", "age_range": "35_44", "income_range": "prefer_not_to_say"}');

update public.profiles set role = 'admin' where id = '00000000-0000-0000-0000-00000000000a';
update public.profiles set role = 'driver' where id = '00000000-0000-0000-0000-00000000000c';

insert into public.routes (id, name, color, is_active, encoded_polyline) values
  ('20000000-0000-0000-0000-000000000001', 'Blue Line', '#0000ff', true, '_p~iF~ps|U_ulLnnqC_mqNvxq`@'),
  ('20000000-0000-0000-0000-000000000002', 'Gold Line', '#ffd700', false, null);

-- ============================================
-- CONSTRAINTS (as postgres)
-- ============================================
-- Table check constraints hold even for postgres, which bypasses RLS.
select throws_ok(
  $$ insert into public.routes (name, color, is_active) values ('No Path', '#123456', true) $$,
  '23514', null,
  'an active route must have an encoded_polyline'
);

select throws_ok(
  $$ insert into public.routes (name, color, distance_m) values ('Negative Distance', '#123456', -1) $$,
  '23514', null,
  'distance_m cannot be negative'
);

select throws_ok(
  $$ insert into public.routes (name, color, typical_duration_s) values ('Negative Duration', '#123456', -1) $$,
  '23514', null,
  'typical_duration_s cannot be negative'
);

-- ============================================
-- GRANTS
-- ============================================
-- anon can't write at all; authenticated can't write system columns or delete.
select ok(
  not has_table_privilege('anon', 'public.routes', 'insert,update,delete'),
  'anon holds no write grant on routes'
);

select ok(
  not has_column_privilege('authenticated', 'public.routes', 'id', 'insert,update'),
  'authenticated cannot write id'
);

select ok(
  not has_column_privilege('authenticated', 'public.routes', 'created_at', 'insert,update'),
  'authenticated cannot write created_at'
);

select ok(
  not has_column_privilege('authenticated', 'public.routes', 'updated_at', 'insert,update'),
  'authenticated cannot write updated_at'
);

select ok(
  not has_table_privilege('authenticated', 'public.routes', 'delete'),
  'authenticated holds no delete grant on routes'
);

-- ============================================
-- ANON
-- ============================================
-- Signed-out users read active routes only and can't create, edit, or delete.
set local role anon;

select results_eq(
  $$ select name from public.routes order by name $$,
  array['Blue Line'],
  'anon sees the active route but not the inactive one'
);

select throws_ok(
  $$ insert into public.routes (name, color) values ('Anon Line', '#123456') $$,
  '42501', null,
  'anon cannot create a route'
);

select throws_ok(
  $$ update public.routes set name = 'Hacked' $$,
  '42501', null,
  'anon cannot edit a route'
);

select throws_ok(
  $$ delete from public.routes $$,
  '42501', null,
  'anon cannot delete a route'
);

reset role;

-- ============================================
-- RIDER
-- ============================================
-- Riders read active routes only and can't create, edit, or delete.
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000b", "role": "authenticated"}';

select results_eq(
  $$ select name from public.routes order by name $$,
  array['Blue Line'],
  'rider sees the active route but not the inactive one'
);

select throws_ok(
  $$ insert into public.routes (name, color) values ('Rider Line', '#123456') $$,
  '42501', null,
  'rider cannot create a route'
);

-- No WHERE on purpose: a WHERE would also apply the select policy and hide a broken update policy.
-- RLS blocks this silently (0 rows, no error), so check the rows as postgres afterwards.
update public.routes set name = 'Hacked';

select throws_ok(
  $$ delete from public.routes $$,
  '42501', null,
  'rider cannot delete a route'
);

reset role;

select is_empty(
  $$ select * from public.routes where name = 'Hacked' $$,
  'rider cannot edit a route'
);

-- ============================================
-- DRIVER
-- ============================================
-- Drivers get the same access as riders: active routes only, no creating.
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000c", "role": "authenticated"}';

select results_eq(
  $$ select name from public.routes order by name $$,
  array['Blue Line'],
  'driver sees the active route but not the inactive one'
);

select throws_ok(
  $$ insert into public.routes (name, color) values ('Driver Line', '#123456') $$,
  '42501', null,
  'driver cannot create a route'
);

reset role;

-- ============================================
-- ADMIN
-- ============================================
-- Admins read every route, create and edit routes (within the table's checks), and can't delete.
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000a", "role": "authenticated"}';

select results_eq(
  $$ select name from public.routes order by name $$,
  array['Blue Line', 'Gold Line'],
  'admin sees active and inactive routes'
);

select lives_ok(
  $$ insert into public.routes (name, color) values ('Green Line', '#00ff00') $$,
  'admin can create a route'
);

select is(
  (select is_active from public.routes where name = 'Green Line'),
  false,
  'a new route starts inactive'
);

select throws_ok(
  $$ update public.routes set is_active = true where id = '20000000-0000-0000-0000-000000000002' $$,
  '23514', null,
  'activating a route with no encoded_polyline fails'
);

select throws_ok(
  $$ update public.routes set color = 'blue' where id = '20000000-0000-0000-0000-000000000002' $$,
  '23514', null,
  'a named color is rejected'
);

select throws_ok(
  $$ update public.routes set color = '#12345' where id = '20000000-0000-0000-0000-000000000002' $$,
  '23514', null,
  'a 5-digit hex color is rejected'
);

select throws_ok(
  $$ insert into public.routes (name, color) values ('Blue Line', '#123456') $$,
  '23505', null,
  'route names must be unique'
);

select throws_ok(
  $$ insert into public.routes (name, color) values ('', '#123456') $$,
  '23514', null,
  'an empty route name is rejected'
);

select throws_ok(
  $$ insert into public.routes (name, color) values (repeat('a', 51), '#123456') $$,
  '23514', null,
  'a route name over 50 characters is rejected'
);

select lives_ok(
  $$ update public.routes set is_active = false where id = '20000000-0000-0000-0000-000000000001' $$,
  'admin can deactivate a route'
);

select throws_ok(
  $$ delete from public.routes where id = '20000000-0000-0000-0000-000000000002' $$,
  '42501', null,
  'admin cannot delete a route'
);

select * from finish();
rollback;
