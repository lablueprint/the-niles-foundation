-- ============================================
-- PROFILES TABLE TESTS
-- Run with: supabase test db
-- Everything runs inside a transaction and is rolled back at the end,
-- so no test data is left behind.
-- ============================================
begin;

create extension if not exists pgtap with schema extensions;

select plan(58);

-- ============================================
-- SETUP: seed test users (runs as postgres, no signed-in user)
-- ============================================
-- Inserting into auth.users fires private.add_user(), which creates the profile.
insert into auth.users (id, email, raw_user_meta_data) values
    ('11111111-1111-1111-1111-111111111111', 'rider@test.com',
     '{"first_name": "Riley", "last_name": "Rider", "age_range": "18_24", "income_range": "under_15000"}'),
    ('22222222-2222-2222-2222-222222222222', 'driver@test.com',
     '{"first_name": "Dana", "last_name": "Driver", "age_range": "25_34", "income_range": "50000_74999"}'),
    ('33333333-3333-3333-3333-333333333333', 'admin@test.com',
     '{"first_name": "Avery", "last_name": "Admin", "age_range": "35_44", "income_range": "100000_plus"}'),
    ('44444444-4444-4444-4444-444444444444', 'rider2@test.com',
     '{"first_name": "Robin", "last_name": "Second", "age_range": "45_54", "income_range": "prefer_not_to_say"}');

-- No signed-in user here, so the trigger allows setting roles (like the dashboard would).
update public.profiles set role = 'driver', display_name = 'Dana D'
    where id = '22222222-2222-2222-2222-222222222222';
update public.profiles set role = 'admin'
    where id = '33333333-3333-3333-3333-333333333333';


-- ============================================
-- 1. SIGN UP (private.add_user trigger)
-- ============================================
select is(
    (select count(*)::int from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    1,
    'Signing up creates a profile'
);

select is(
    (select role from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    'rider'::public.user_role,
    'New profiles default to role = rider'
);

select is(
    (select email from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    'rider@test.com',
    'Email is copied from auth.users'
);

select results_eq(
    $$ select first_name, last_name, age_range, income_range
       from public.profiles where id = '11111111-1111-1111-1111-111111111111' $$,
    $$ values ('Riley'::text, 'Rider'::text, '18_24'::public.age_range, 'under_15000'::public.income_range) $$,
    'Name, age_range and income_range are copied from sign-up metadata'
);

select is(
    (select full_name from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    'Riley Rider',
    'full_name is generated from first_name and last_name'
);

select is(
    (select notify_announcements from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    true,
    'notify_announcements defaults to true'
);

insert into auth.users (id, email, raw_user_meta_data) values
    ('55555555-5555-5555-5555-555555555555', 'nolast@test.com',
     '{"first_name": "  Solo  ", "last_name": "   ", "age_range": "65_plus", "income_range": "25000_34999"}');

select is(
    (select first_name from public.profiles where id = '55555555-5555-5555-5555-555555555555'),
    'Solo',
    'Sign up trims spaces around first_name'
);

select is(
    (select last_name from public.profiles where id = '55555555-5555-5555-5555-555555555555'),
    null,
    'A blank last_name is stored as null'
);

select is(
    (select full_name from public.profiles where id = '55555555-5555-5555-5555-555555555555'),
    'Solo',
    'full_name has no trailing space when last_name is missing'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'nofirst@test.com',
        '{"last_name": "X", "age_range": "18_24", "income_range": "under_15000"}') $$,
    '23502',
    null,
    'Sign up missing first_name fails'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'blank@test.com',
        '{"first_name": "   ", "age_range": "18_24", "income_range": "under_15000"}') $$,
    '23514',
    null,
    'Sign up with a blank first_name fails'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'noage@test.com',
        '{"first_name": "No", "income_range": "under_15000"}') $$,
    '23502',
    null,
    'Sign up missing age_range fails'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'noincome@test.com',
        '{"first_name": "No", "age_range": "18_24"}') $$,
    '23502',
    null,
    'Sign up missing income_range fails'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'badage@test.com',
        '{"first_name": "Bad", "age_range": "twenty", "income_range": "under_15000"}') $$,
    '22P02',
    null,
    'Sign up with an invalid age_range fails'
);

select is(
    (select count(*)::int from auth.users where id = '66666666-6666-6666-6666-666666666666'),
    0,
    'A failed profile insert also rolls back the auth.users row'
);

select throws_ok(
    $$ insert into auth.users (id, email, raw_user_meta_data) values
       ('66666666-6666-6666-6666-666666666666', 'longname@test.com',
        jsonb_build_object('first_name', repeat('a', 51), 'age_range', '18_24', 'income_range', 'under_15000')) $$,
    '23514',
    null,
    'Sign up with a first_name over 50 characters fails'
);


-- ============================================
-- 2. VISITORS (anon)
-- ============================================
set local role anon;
set local request.jwt.claims = '{"role": "anon"}';

select throws_ok(
    $$ select * from public.profiles $$,
    '42501',
    null,
    'Visitors cannot read the profiles table'
);

select throws_ok(
    $$ update public.profiles set first_name = 'Hacked' $$,
    '42501',
    null,
    'Visitors cannot update profiles'
);

select results_eq(
    $$ select id, display_name from public.driver_display_names $$,
    $$ values ('22222222-2222-2222-2222-222222222222'::uuid, 'Dana D'::text) $$,
    'Visitors can read driver display names (and only drivers are listed)'
);

reset role;


-- ============================================
-- 3. DRIVER_DISPLAY_NAMES VIEW SHAPE
-- ============================================
select columns_are(
    'public', 'driver_display_names',
    array['id', 'display_name'],
    'driver_display_names only exposes id and display_name'
);


-- ============================================
-- 4. RIDER
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

-- Reading
select is(
    (select count(*)::int from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    1,
    'Rider can read their own row'
);

select is(
    (select count(*)::int from public.profiles),
    1,
    'Rider cannot read anyone else''s rows'
);

select is(
    (select count(*)::int from public.driver_display_names),
    1,
    'Rider can read driver display names'
);

-- Editing own allowed fields
select lives_ok(
    $$ update public.profiles
       set first_name = 'Riles', last_name = 'R', display_name = 'RR', phone = '+15555550123',
           age_range = '25_34', income_range = '15000_24999', notify_announcements = false
       where id = '11111111-1111-1111-1111-111111111111' $$,
    'Rider can update all their own editable fields'
);

select results_eq(
    $$ select first_name, full_name, phone, notify_announcements
       from public.profiles where id = '11111111-1111-1111-1111-111111111111' $$,
    $$ values ('Riles'::text, 'Riles R'::text, '+15555550123'::text, false) $$,
    'Rider''s updates are saved and full_name is regenerated'
);

-- Trimming names
update public.profiles
    set first_name = '  Riles  ', last_name = '  R  ', display_name = '  RR  '
    where id = '11111111-1111-1111-1111-111111111111';

select results_eq(
    $$ select first_name, last_name, display_name, full_name
       from public.profiles where id = '11111111-1111-1111-1111-111111111111' $$,
    $$ values ('Riles'::text, 'R'::text, 'RR'::text, 'Riles R'::text) $$,
    'Spaces around names are trimmed on update'
);

select throws_ok(
    $$ update public.profiles set first_name = '   '
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '23514',
    null,
    'first_name cannot be updated to only spaces'
);

update public.profiles set last_name = '   ', display_name = '   '
    where id = '11111111-1111-1111-1111-111111111111';

select results_eq(
    $$ select last_name, display_name, full_name
       from public.profiles where id = '11111111-1111-1111-1111-111111111111' $$,
    $$ values (null::text, null::text, 'Riles'::text) $$,
    'Blank last_name and display_name are stored as null'
);

-- Check constraints
select throws_ok(
    $$ update public.profiles set phone = '555-0123'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '23514',
    null,
    'Phone numbers must be in E.164 format (e.g. +15555550123)'
);

select throws_ok(
    $$ update public.profiles set display_name = repeat('a', 31)
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '23514',
    null,
    'display_name cannot be over 30 characters'
);

select throws_ok(
    $$ update public.profiles set last_name = repeat('a', 51)
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '23514',
    null,
    'last_name cannot be over 50 characters'
);

-- Role
select throws_ok(
    $$ update public.profiles set role = 'admin'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    'P0001',
    'You cannot change your own role',
    'Rider cannot change their own role'
);

-- Columns not in the update grant
select throws_ok(
    $$ update public.profiles set email = 'new@test.com'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '42501',
    null,
    'Rider cannot change their email'
);

select throws_ok(
    $$ update public.profiles set id = '99999999-9999-9999-9999-999999999999'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '42501',
    null,
    'Rider cannot change their id'
);

select throws_ok(
    $$ update public.profiles set created_at = now() - interval '1 year'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '42501',
    null,
    'Rider cannot change created_at'
);

select throws_ok(
    $$ update public.profiles set updated_at = now() - interval '1 year'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    '42501',
    null,
    'Rider cannot change updated_at'
);

-- Insert / delete
select throws_ok(
    $$ insert into public.profiles (id, first_name, email, age_range, income_range)
       values ('99999999-9999-9999-9999-999999999999', 'Fake', 'fake@test.com', '18_24', 'under_15000') $$,
    '42501',
    null,
    'Rider cannot insert profiles'
);

select throws_ok(
    $$ delete from public.profiles where id = '11111111-1111-1111-1111-111111111111' $$,
    '42501',
    null,
    'Rider cannot delete profiles'
);

-- Other people's rows: RLS hides them, so these updates silently affect 0 rows
update public.profiles set first_name = 'Hacked'
    where id = '44444444-4444-4444-4444-444444444444';
update public.profiles set role = 'admin'
    where id = '44444444-4444-4444-4444-444444444444';

reset role;
set local request.jwt.claims = '';

select results_eq(
    $$ select first_name, role from public.profiles where id = '44444444-4444-4444-4444-444444444444' $$,
    $$ values ('Robin'::text, 'rider'::public.user_role) $$,
    'Rider cannot change another user''s fields or role'
);


-- ============================================
-- 5. DRIVER
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "22222222-2222-2222-2222-222222222222", "role": "authenticated"}';

select is(
    (select count(*)::int from public.profiles),
    1,
    'Driver can only read their own row'
);

select throws_ok(
    $$ update public.profiles set role = 'admin'
       where id = '22222222-2222-2222-2222-222222222222' $$,
    'P0001',
    'You cannot change your own role',
    'Driver cannot change their own role'
);

select lives_ok(
    $$ update public.profiles set display_name = 'Dana Drives'
       where id = '22222222-2222-2222-2222-222222222222' $$,
    'Driver can update their own display_name'
);

update public.profiles set role = 'driver'
    where id = '44444444-4444-4444-4444-444444444444';

reset role;
set local request.jwt.claims = '';

select is(
    (select role from public.profiles where id = '44444444-4444-4444-4444-444444444444'),
    'rider'::public.user_role,
    'Driver cannot change another user''s role'
);

select is(
    (select display_name from public.driver_display_names where id = '22222222-2222-2222-2222-222222222222'),
    'Dana Drives',
    'driver_display_names shows the driver''s updated display_name'
);


-- ============================================
-- 6. ADMIN
-- ============================================
set local role authenticated;
set local request.jwt.claims = '{"sub": "33333333-3333-3333-3333-333333333333", "role": "authenticated"}';

select is(
    (select count(*)::int from public.profiles),
    5,
    'Admin can read every row'
);

select lives_ok(
    $$ update public.profiles set role = 'driver'
       where id = '44444444-4444-4444-4444-444444444444' $$,
    'Admin can change another user''s role'
);

select is(
    (select role from public.profiles where id = '44444444-4444-4444-4444-444444444444'),
    'driver'::public.user_role,
    'The role change by the admin is saved'
);

select throws_ok(
    $$ update public.profiles set role = 'rider'
       where id = '33333333-3333-3333-3333-333333333333' $$,
    'P0001',
    'You cannot change your own role',
    'Admin cannot change their own role'
);

select throws_ok(
    $$ update public.profiles set first_name = 'Changed'
       where id = '44444444-4444-4444-4444-444444444444' $$,
    'P0001',
    'You can only change the role on another user''s profile',
    'Admin cannot change another user''s other fields'
);

select throws_ok(
    $$ update public.profiles set role = 'rider', phone = '+15555550000'
       where id = '44444444-4444-4444-4444-444444444444' $$,
    'P0001',
    'You can only change the role on another user''s profile',
    'Admin cannot sneak other field changes in with a role change'
);

select throws_ok(
    $$ update public.profiles set email = 'other@test.com'
       where id = '44444444-4444-4444-4444-444444444444' $$,
    '42501',
    null,
    'Admin cannot change another user''s email'
);

select lives_ok(
    $$ update public.profiles set display_name = 'The Admin'
       where id = '33333333-3333-3333-3333-333333333333' $$,
    'Admin can update their own fields'
);

select throws_ok(
    $$ delete from public.profiles where id = '44444444-4444-4444-4444-444444444444' $$,
    '42501',
    null,
    'Admin cannot delete profiles'
);

reset role;
set local request.jwt.claims = '';


-- ============================================
-- 7. UPDATED_AT TRIGGER
-- ============================================
-- now() is fixed for the whole transaction, so first push updated_at into the
-- past (with the trigger off), then check an update sets it back to now().
alter table public.profiles disable trigger set_updated_at;
update public.profiles set updated_at = '2000-01-01'
    where id = '11111111-1111-1111-1111-111111111111';
alter table public.profiles enable trigger set_updated_at;

set local role authenticated;
set local request.jwt.claims = '{"sub": "11111111-1111-1111-1111-111111111111", "role": "authenticated"}';

update public.profiles set display_name = 'Riley!'
    where id = '11111111-1111-1111-1111-111111111111';

select is(
    (select updated_at from public.profiles where id = '11111111-1111-1111-1111-111111111111'),
    now(),
    'Updating a profile refreshes updated_at'
);

reset role;
set local request.jwt.claims = '';


-- ============================================
-- 8. NO SIGNED-IN USER (dashboard / service role) AND DELETION
-- ============================================
select lives_ok(
    $$ update public.profiles set role = 'admin'
       where id = '11111111-1111-1111-1111-111111111111' $$,
    'With no signed-in user (dashboard), roles can be changed'
);

delete from auth.users where id = '55555555-5555-5555-5555-555555555555';

select is(
    (select count(*)::int from public.profiles where id = '55555555-5555-5555-5555-555555555555'),
    0,
    'Deleting an auth user deletes their profile'
);


-- ============================================
-- 9. EMAIL SYNC (private.sync_user_email trigger)
-- ============================================
-- Supabase Auth updates auth.users.email once a user confirms an email change.
set local role supabase_auth_admin;
update auth.users set email = 'rider2-new@test.com'
    where id = '44444444-4444-4444-4444-444444444444';
reset role;

select is(
    (select email from public.profiles where id = '44444444-4444-4444-4444-444444444444'),
    'rider2-new@test.com',
    'Changing the email in auth.users updates the profile email'
);

select is(
    (select email from public.profiles where id = '22222222-2222-2222-2222-222222222222'),
    'driver@test.com',
    'Other profiles keep their email'
);


select * from finish();
rollback;
