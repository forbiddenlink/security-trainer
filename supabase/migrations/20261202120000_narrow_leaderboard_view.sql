-- Narrow the public leaderboard view.
--
-- Audit 2026-12-02: public.leaderboard is a SECURITY DEFINER view (security_invoker = false)
-- readable by anon, and it returned every profile row including `id`, which is the auth.users
-- uuid. Anyone holding the public anon key could call
--   GET /rest/v1/leaderboard?select=id,display_name,avatar_url,xp,level
-- with no limit and enumerate every account id, name and avatar.
--
-- /leaderboard is a public route (src/App.tsx:98, no auth guard) and the app shows it to logged-out
-- visitors, so the view stays public. This migration narrows it instead of revoking:
--   * drops `id` (no caller needs it after the client change in this PR)
--   * caps the view at the top 100 rows (client reads the top 50)
--   * adds my_leaderboard_rank(), authenticated only, so a signed-in user still gets their own rank
--     without the view exposing ids or the full table
--
-- The view stays definer-rights on purpose: profiles SELECT is owner-only
-- (20260803000000_harden_profiles_rls.sql), so security_invoker would show each visitor one row.
--
-- ORDER: deploy the client change first, then apply this. The pre-change client selects `id` and
-- would get an error from the new view until it is redeployed.
-- NOT APPLIED by the PR that adds this file.
--
-- DROP + CREATE (not CREATE OR REPLACE) because a view cannot lose a column. Wrapped in one
-- transaction so anon never sees a window with no view.

begin;
set local lock_timeout = '5s';

drop view if exists public.leaderboard;

create view public.leaderboard
with (security_invoker = false) as
    select display_name, avatar_url, xp, level
    from public.profiles
    order by xp desc nulls last, level desc nulls last
    limit 100;

revoke all on public.leaderboard from public, anon, authenticated;
grant select on public.leaderboard to anon, authenticated, service_role;

create or replace function public.my_leaderboard_rank()
returns integer
language sql
stable
security definer
set search_path = ''
as $$
    select case
        when (select auth.uid()) is null then null
        else (
            select count(*)::integer + 1
            from public.profiles as p
            where coalesce(p.xp, 0) > coalesce(
                (select me.xp from public.profiles as me where me.id = (select auth.uid())), 0)
        )
    end;
$$;

revoke all on function public.my_leaderboard_rank() from public, anon, authenticated;
grant execute on function public.my_leaderboard_rank() to authenticated, service_role;

commit;
