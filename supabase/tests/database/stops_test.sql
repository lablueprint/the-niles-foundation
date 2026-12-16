begin;
select plan(22);

-- ============================================
-- SETUP (as postgres)
-- ============================================
insert into auth.users (id, email, raw_user_meta_data) values
  ('00000000-0000-0000-0000-00000000000a', 'admin@test.com',
   '{"first_name": "Ada", "last_name": "Admin", "age_range": "25_34", "income_range": "prefer_not_to_say"}'),
  ('00000000-0000-0000-0000-00000000000b', 'rider@test.com',
   '{"first_name": "Riley", "last_name": "Rider", "age_range": "18_24", "income_range": "prefer_not_to_say"}'),
  ('00000000-0000-0000-0000-00000000000c', 'driver@test.com',
   '{"first_name": "Drew", "last_name": "Driver", "age_range": "35_44", "income_range": "prefer_not_to_say"}');

update public.profiles set role = 'admin' where id = '00000000-0000-0000-0000-00000000000a';
update public.profiles set role = 'driver' where id = '00000000-0000-0000-0000-00000000000c';

-- TODO: once route_stops exists, seed an active and an inactive route, then change the anon/rider/driver
-- "sees no stops" tests to expect only stops on the active route.
insert into public.stops (id, name, zip_code, latitude, longitude, updated_at) values
  ('10000000-0000-0000-0000-000000000001', 'Ackerman Union', '90024', 34.0705, -118.4441, '2020-01-01'),
  ('10000000-0000-0000-0000-000000000002', 'Royce Hall', '90024', 34.0729, -118.4422, '2020-01-01');

-- ============================================
-- GRANTS
-- ============================================
select ok(
  not has_table_privilege('anon', 'public.stops', 'insert,update,delete'),
  'anon holds no write grant on stops'
);

select ok(
  not has_column_privilege('authenticated', 'public.stops', 'id', 'insert,update'),
  'authenticated cannot write id'
);

select ok(
  not has_column_privilege('authenticated', 'public.stops', 'created_at', 'insert,update'),
  'authenticated cannot write created_at'
);

select ok(
  not has_column_privilege('authenticated', 'public.stops', 'updated_at', 'insert,update'),
  'authenticated cannot write updated_at'
);

-- ============================================
-- ANON
-- ============================================
set local role anon;

select is_empty(
  $$ select * from public.stops $$,
  'anon sees no stops'
);

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Anon Stop', '90024', 34.07, -118.44) $$,
  '42501', null,
  'anon cannot create a stop'
);

select throws_ok(
  $$ update public.stops set name = 'Hacked' $$,
  '42501', null,
  'anon cannot edit a stop'
);

select throws_ok(
  $$ delete from public.stops $$,
  '42501', null,
  'anon cannot delete a stop'
);

reset role;

-- ============================================
-- RIDER
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000b", "role": "authenticated"}';

select is_empty(
  $$ select * from public.stops $$,
  'rider sees no stops'
);

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Rider Stop', '90024', 34.07, -118.44) $$,
  '42501', null,
  'rider cannot create a stop'
);

-- No WHERE on purpose: a WHERE would also apply the select policy and hide a broken update/delete policy.
-- RLS blocks these silently (0 rows, no error), so check the rows as postgres afterwards.
update public.stops set zip_code = '00000';
delete from public.stops;

reset role;

select is_empty(
  $$ select * from public.stops where zip_code = '00000' $$,
  'rider cannot edit a stop'
);

select is(
  (select count(*) from public.stops),
  2::bigint,
  'rider cannot delete a stop'
);

-- ============================================
-- DRIVER
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000c", "role": "authenticated"}';

select is_empty(
  $$ select * from public.stops $$,
  'driver sees no stops'
);

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Driver Stop', '90024', 34.07, -118.44) $$,
  '42501', null,
  'driver cannot create a stop'
);

reset role;

-- ============================================
-- ADMIN
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "00000000-0000-0000-0000-00000000000a", "role": "authenticated"}';

select results_eq(
  $$ select name from public.stops order by name $$,
  array['Ackerman Union', 'Royce Hall'],
  'admin sees every stop'
);

select lives_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Pauley Pavilion', '90024', 34.0703, -118.4468) $$,
  'admin can create a stop'
);

update public.stops set name = 'Ackerman Student Union' where id = '10000000-0000-0000-0000-000000000001';

select is(
  (select name from public.stops where id = '10000000-0000-0000-0000-000000000001'),
  'Ackerman Student Union',
  'admin can edit a stop'
);

select is(
  (select updated_at from public.stops where id = '10000000-0000-0000-0000-000000000001'),
  now(),
  'editing a stop refreshes updated_at'
);

delete from public.stops where id = '10000000-0000-0000-0000-000000000002';

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Bad Zip', '9002', 34.07, -118.44) $$,
  '23514',
  'new row for relation "stops" violates check constraint "stops_zip_code_check"',
  'zip code must be 5 digits'
);

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Bad Latitude', '90024', 90.0001, -118.44) $$,
  '23514',
  'new row for relation "stops" violates check constraint "stops_latitude_check"',
  'latitude must be between -90 and 90'
);

select throws_ok(
  $$ insert into public.stops (name, zip_code, latitude, longitude)
     values ('Bad Longitude', '90024', 34.07, -180.0001) $$,
  '23514',
  'new row for relation "stops" violates check constraint "stops_longitude_check"',
  'longitude must be between -180 and 180'
);

reset role;

select is_empty(
  $$ select * from public.stops where id = '10000000-0000-0000-0000-000000000002' $$,
  'admin can delete a stop'
);

select * from finish();
rollback;
