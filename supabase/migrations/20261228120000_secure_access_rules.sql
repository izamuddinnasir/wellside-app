-- Replaces the open "all" policies (using true / with check true) on 16 tables
-- with rules per role.
--
--   Signed out : services and shop opening rules only
--   Customer   : own profile and bookings, barbers, and other people's upcoming
--                bookings as busy times (no names, phones or walk-in details)
--   Barber     : own bookings and tickets, and the customers on those bookings
--   Admin      : everything
--
-- The server's secret key (service_role) bypasses these rules.
-- Deploy the matching web changes BEFORE running this: the home page, booking
-- emails, walk-in queue and sign-up used to rely on the open policies.

begin;

-- ---------------------------------------------------------------------------
-- 1. Helpers. Kept in a schema the API does not expose. SECURITY DEFINER lets
--    policies look at profiles/bookings without recursing into their own rules.
-- ---------------------------------------------------------------------------
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated, service_role;

create or replace function private.is_admin()
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.profiles
    where id = (select auth.uid()) and role = 'admin'
  );
$$;

-- People the signed-in user shares a booking with: the barbers they booked, and
-- (for barbers) the customers who booked them.
create or replace function private.booking_contacts()
returns setof uuid
language sql stable security definer set search_path = ''
as $$
  select barber_id from public.bookings where customer_id = (select auth.uid())
  union
  select customer_id from public.bookings
  where barber_id = (select auth.uid()) and customer_id is not null;
$$;

revoke all on function private.is_admin(), private.booking_contacts() from public;
grant execute on function private.is_admin(), private.booking_contacts()
  to authenticated, service_role;

-- ---------------------------------------------------------------------------
-- 2. Remove the open policies.
-- ---------------------------------------------------------------------------
drop policy if exists "all" on public.barber_unavailability;
drop policy if exists "all" on public.booking_ref_counters;
drop policy if exists "all" on public.bookings;
drop policy if exists "barber_update_booking_status" on public.bookings;
drop policy if exists "all" on public.products;
drop policy if exists "all" on public.profiles;
drop policy if exists "all" on public.queue_entries;
drop policy if exists "all" on public.services;
drop policy if exists "all" on public.shifts;
drop policy if exists "all" on public.shop_booking_settings;
drop policy if exists "all" on public.shop_rest_windows;
drop policy if exists "all" on public.shop_temporary_closures;
drop policy if exists "all" on public.shop_weekly_schedule;
drop policy if exists "all" on public.ticket_items;
drop policy if exists "all" on public.ticket_no_counters;
drop policy if exists "all" on public.tickets;
drop policy if exists "all" on public.walk_in_customers;

-- ---------------------------------------------------------------------------
-- 3. Admins manage everything in these tables.
-- ---------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array[
    'barber_unavailability', 'bookings', 'products', 'profiles', 'queue_entries',
    'services', 'shifts', 'shop_booking_settings', 'shop_rest_windows',
    'shop_temporary_closures', 'shop_weekly_schedule', 'ticket_items', 'tickets',
    'walk_in_customers'
  ] loop
    execute format('drop policy if exists "Admins manage all" on public.%I', t);
    execute format(
      'create policy "Admins manage all" on public.%I for all to authenticated
         using ((select private.is_admin())) with check ((select private.is_admin()))', t);
  end loop;
end $$;

-- ---------------------------------------------------------------------------
-- 4. Public shop information.
-- ---------------------------------------------------------------------------
do $$
declare t text;
begin
  foreach t in array array[
    'services', 'shop_booking_settings', 'shop_rest_windows',
    'shop_temporary_closures', 'shop_weekly_schedule'
  ] loop
    execute format('drop policy if exists "Anyone can read" on public.%I', t);
    execute format(
      'create policy "Anyone can read" on public.%I for select to anon, authenticated using (true)', t);
    execute format('revoke insert, update, delete on public.%I from anon', t);
  end loop;
end $$;

-- ---------------------------------------------------------------------------
-- 5. Profiles.
-- ---------------------------------------------------------------------------
drop policy if exists "Read own profile" on public.profiles;
create policy "Read own profile" on public.profiles
  for select to authenticated
  using (id = (select auth.uid()));

drop policy if exists "Read barbers" on public.profiles;
create policy "Read barbers" on public.profiles
  for select to authenticated
  using (role = 'barber' and is_active);

drop policy if exists "Read people on own bookings" on public.profiles;
create policy "Read people on own bookings" on public.profiles
  for select to authenticated
  using (id in (select private.booking_contacts()));

drop policy if exists "Create own profile" on public.profiles;
create policy "Create own profile" on public.profiles
  for insert to authenticated
  with check (id = (select auth.uid()));

drop policy if exists "Update own profile" on public.profiles;
create policy "Update own profile" on public.profiles
  for update to authenticated
  using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

drop policy if exists "Customers delete own profile" on public.profiles;
create policy "Customers delete own profile" on public.profiles
  for delete to authenticated
  using (id = (select auth.uid()) and role = 'customer');

-- People may edit their own name, phone and photo. Only admins and the server
-- may set role, status, level or working hours.
create or replace function public.guard_profile_fields()
returns trigger
language plpgsql set search_path = ''
as $$
declare
  v_auth_email text;
begin
  if current_user not in ('anon', 'authenticated') then
    return new;
  end if;

  -- Sign-up with email confirmation saves the profile before there is a session.
  -- handle_new_user() has already stored those details, so skip the write quietly;
  -- raising here would show an error in app versions already installed on phones.
  if current_user = 'anon' then
    return null;
  end if;

  if private.is_admin() then
    return new;
  end if;

  v_auth_email := (select auth.jwt()) ->> 'email';

  if tg_op = 'INSERT' then
    new.role := 'customer';
    new.is_active := true;
    new.barber_level := null;
    new.working_start_time := null;
    new.working_end_time := null;
    new.off_days := '{}';
    new.email := coalesce(v_auth_email, new.email);
    return new;
  end if;

  if new.role is distinct from old.role
     or new.is_active is distinct from old.is_active
     or new.barber_level is distinct from old.barber_level
     or new.working_start_time is distinct from old.working_start_time
     or new.working_end_time is distinct from old.working_end_time
     or new.off_days is distinct from old.off_days
  then
    raise exception 'Only an admin can change this' using errcode = '42501';
  end if;

  -- Booking emails go to this address, so it must be the one they sign in with.
  if new.email is distinct from old.email
     and lower(new.email) is distinct from lower(v_auth_email)
  then
    new.email := old.email;
  end if;

  return new;
end;
$$;
revoke all on function public.guard_profile_fields() from public, anon, authenticated;

drop trigger if exists trg_profiles_guard_fields on public.profiles;
create trigger trg_profiles_guard_fields
  before insert or update on public.profiles
  for each row execute function public.guard_profile_fields();

-- Store the sign-up details with the account. The role in the metadata is chosen
-- by the person signing up, so it is ignored: everyone starts as a customer.
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare
  v_phone text := nullif(trim(new.raw_user_meta_data ->> 'phone'), '');
begin
  -- Phone numbers are unique; a duplicate must not block the account.
  if v_phone is not null
     and exists (select 1 from public.profiles where phone = v_phone) then
    v_phone := null;
  end if;

  insert into public.profiles (id, email, first_name, last_name, phone, created_at, updated_at)
  values (
    new.id,
    new.email,
    nullif(trim(new.raw_user_meta_data ->> 'first_name'), ''),
    nullif(trim(new.raw_user_meta_data ->> 'last_name'), ''),
    v_phone,
    now(),
    now()
  )
  on conflict (id) do nothing;
  return new;
end $$;
revoke all on function public.handle_new_user() from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 6. Bookings.
-- ---------------------------------------------------------------------------
drop policy if exists "Customers read own bookings" on public.bookings;
create policy "Customers read own bookings" on public.bookings
  for select to authenticated
  using (customer_id = (select auth.uid()));

drop policy if exists "Barbers read own bookings" on public.bookings;
create policy "Barbers read own bookings" on public.bookings
  for select to authenticated
  using (barber_id = (select auth.uid()));

-- The mobile app works out free slots from this table, so upcoming bookings stay
-- readable as busy times. Can be dropped once the app gets slots another way.
drop policy if exists "Read upcoming busy times" on public.bookings;
create policy "Read upcoming busy times" on public.bookings
  for select to authenticated
  using (status <> 'cancelled' and end_at > now() - interval '1 day');

drop policy if exists "Customers create own bookings" on public.bookings;
create policy "Customers create own bookings" on public.bookings
  for insert to authenticated
  with check (
    customer_id = (select auth.uid())
    and status = 'scheduled'
    -- Must be a real barber. Otherwise naming another customer here would make
    -- them a "booking contact" and reveal their profile.
    and barber_id in (select id from public.profiles where role = 'barber' and is_active)
  );

-- One review per booking, by the customer who had it.
drop policy if exists "Customers can insert own reviews" on public.barber_reviews;
create policy "Customers can insert own reviews" on public.barber_reviews
  for insert to authenticated
  with check (
    customer_id = (select auth.uid())
    and exists (
      select 1 from public.bookings b
      where b.id = booking_id
        and b.customer_id = (select auth.uid())
        and b.barber_id = barber_reviews.barber_id
        and b.status = 'completed'
    )
  );

revoke select, insert, update, delete on public.bookings from anon, authenticated;
-- Everything except walk_in_name and walk_in_customer_id.
grant select (
  id, customer_id, barber_id, service_id, start_at, end_at, status, cancelled_at,
  created_at, updated_at, time_range, booking_date, booking_ref, shift_id,
  no_show_at, queue_number, checked_in_at
) on public.bookings to authenticated;
grant insert (customer_id, barber_id, service_id, start_at, end_at, status)
  on public.bookings to authenticated;

-- ---------------------------------------------------------------------------
-- 7. Barber time off: busy times only, without the reason.
-- ---------------------------------------------------------------------------
drop policy if exists "Read barber time off" on public.barber_unavailability;
create policy "Read barber time off" on public.barber_unavailability
  for select to authenticated using (true);
revoke select on public.barber_unavailability from authenticated;
grant select (id, barber_id, start_at, end_at) on public.barber_unavailability to authenticated;

-- ---------------------------------------------------------------------------
-- 8. Sales. Barbers read their own tickets; only admins write.
-- ---------------------------------------------------------------------------
drop policy if exists "Barbers read own tickets" on public.tickets;
create policy "Barbers read own tickets" on public.tickets
  for select to authenticated
  using (barber_id = (select auth.uid()));

drop policy if exists "Barbers read own ticket items" on public.ticket_items;
create policy "Barbers read own ticket items" on public.ticket_items
  for select to authenticated
  using (ticket_id in (select id from public.tickets where barber_id = (select auth.uid())));

drop policy if exists "Barbers read products on own tickets" on public.products;
create policy "Barbers read products on own tickets" on public.products
  for select to authenticated
  using (id in (select product_id from public.ticket_items));

-- ---------------------------------------------------------------------------
-- 9. Signed-out visitors get nothing from these tables.
-- ---------------------------------------------------------------------------
revoke all on public.barber_unavailability, public.products, public.queue_entries,
  public.shifts, public.ticket_items, public.tickets, public.walk_in_customers
  from anon;
revoke all on public.booking_ref_counters, public.ticket_no_counters
  from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 10. Functions.
-- ---------------------------------------------------------------------------
-- The counters are now private, so the numbering triggers run as their owner.
alter function public.gen_booking_ref() security definer set search_path = '';
alter function public.gen_ticket_no() security definer set search_path = '';
revoke all on function public.gen_booking_ref(), public.gen_ticket_no()
  from public, anon, authenticated;

-- Ownership used "<>", which is never true against NULL: a signed-out caller, or
-- anyone cancelling a walk-in, passed the check.
create or replace function public.cancel_booking(p_booking_id uuid)
returns void
language plpgsql security definer set search_path = ''
as $$
declare
  v_start_at timestamptz;
  v_status text;
  v_customer_id uuid;
begin
  select start_at, status, customer_id into v_start_at, v_status, v_customer_id
  from public.bookings where id = p_booking_id for update;
  if not found then
    raise exception 'Booking not found';
  end if;
  if auth.uid() is null or v_customer_id is distinct from auth.uid() then
    raise exception 'You do not have permission to cancel this booking';
  end if;
  if v_status <> 'scheduled' then
    raise exception 'Only scheduled bookings can be cancelled';
  end if;
  if now() > (v_start_at - interval '2 hours') then
    raise exception 'Booking can only be cancelled at least 2 hours before start time';
  end if;
  update public.bookings set status = 'cancelled', updated_at = now() where id = p_booking_id;
end;
$$;

alter function public.admin_update_booking_status(uuid, text) set search_path = '';

-- Signed-in people only; each function checks the caller itself.
revoke all on function
  public.cancel_booking(uuid),
  public.barber_update_booking_status(uuid, text),
  public.admin_update_booking_status(uuid, text)
  from public, anon;
grant execute on function
  public.cancel_booking(uuid),
  public.barber_update_booking_status(uuid, text),
  public.admin_update_booking_status(uuid, text)
  to authenticated, service_role;

-- Server and scheduled jobs only.
revoke all on function
  public.auto_cancel_overdue_bookings(),
  public.auto_complete_in_progress_bookings(),
  public.create_unpaid_ticket_with_items(uuid, uuid, jsonb),
  public.get_sales_chart_data(timestamptz, timestamptz),
  public.get_shift_stats(),
  public.apply_ticket_inventory(uuid),
  public.revert_ticket_inventory(uuid),
  public.recalc_ticket_totals(uuid)
  from public, anon, authenticated;
grant execute on function
  public.auto_cancel_overdue_bookings(),
  public.auto_complete_in_progress_bookings(),
  public.create_unpaid_ticket_with_items(uuid, uuid, jsonb),
  public.get_sales_chart_data(timestamptz, timestamptz),
  public.get_shift_stats(),
  public.apply_ticket_inventory(uuid),
  public.revert_ticket_inventory(uuid),
  public.recalc_ticket_totals(uuid)
  to service_role;

-- ---------------------------------------------------------------------------
-- 11. Profile photos: people change their own folder, admins any folder.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can upload avatars" on storage.objects;
drop policy if exists "Authenticated users can update avatars" on storage.objects;
drop policy if exists "Authenticated users can delete avatars" on storage.objects;
drop policy if exists "Manage own avatar" on storage.objects;
create policy "Manage own avatar" on storage.objects
  for all to authenticated
  using (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.is_admin()))
  )
  with check (
    bucket_id = 'avatars'
    and ((storage.foldername(name))[1] = (select auth.uid())::text or (select private.is_admin()))
  );

commit;
