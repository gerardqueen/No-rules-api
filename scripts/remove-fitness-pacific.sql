-- ============================================================================
-- Remove the old Fitness Pacific prototype data from the No Rule database.
--
-- Fitness Pacific now runs on its own site and its own Supabase project, with its own
-- members and demo data. None of that is touched here. This only clears what the earlier
-- FP prototype left inside No Rule: the fp_* tables (from the removed server-fp.js) and the
-- athlete logins that FP coaches created in No Rule's users table.
--
-- Run in Railway → Postgres → Query, in two steps.
-- ============================================================================

-- STEP 1: look first. Nothing changes.
-- Who would be removed: athletes that exist only because an FP coach added them
-- (no No Rule coach, not a coach or admin themselves).
select u.id, u.email, u.name, u.role, u.coach_id, u.created_at
from users u
where u.id in (select athlete_id from fp_coach_athletes)
  and u.role = 'athlete'
  and u.coach_id is null
order by u.created_at;

-- How much is in each old FP table.
select 'fp_coach_athletes' t, count(*) from fp_coach_athletes
union all select 'fp_workouts', count(*) from fp_workouts
union all select 'fp_tracking', count(*) from fp_tracking
union all select 'fp_lifts', count(*) from fp_lifts
union all select 'fp_food_log', count(*) from fp_food_log
union all select 'fp_events', count(*) from fp_events;

-- STEP 2: if step 1 lists only FP test athletes (no real No Rule clients), run this block.
-- It is all-or-nothing: if anything fails, nothing is removed.
begin;

delete from users
where id in (select athlete_id from fp_coach_athletes)
  and role = 'athlete'
  and coach_id is null;

drop table if exists fp_events;
drop table if exists fp_food_log;
drop table if exists fp_lifts;
drop table if exists fp_tracking;
drop table if exists fp_workouts;
drop table if exists fp_coach_athletes;

-- Only the FP prototype used this column.
alter table users drop column if exists password_reset_allowed;

commit;
