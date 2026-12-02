-- Security Trainer Database Schema
-- Run this in your Supabase SQL editor to set up the database

-- Create profiles table
create table if not exists public.profiles (
    id uuid references auth.users on delete cascade primary key,
    email text,
    display_name text,
    avatar_url text,
    xp integer default 0,
    level integer default 1,
    badges text[] default '{}',
    completed_modules text[] default '{}',
    completed_lessons text[] default '{}',
    streak_days integer default 0,
    last_login_date text,
    daily_challenge_id text,
    daily_challenge_date text,
    daily_challenge_completed boolean default false,
    updated_at timestamp with time zone default now()
);

-- Enable Row Level Security
alter table public.profiles enable row level security;

-- Create policies
-- SELECT is owner-only: the anon key ships in the client bundle, so a public
-- SELECT policy would expose every user's email. Public reads go through the
-- PII-free `leaderboard` view below instead.
create policy "Users can view their own profile"
    on public.profiles for select
    using (auth.uid() = id);

create policy "Users can insert their own profile"
    on public.profiles for insert
    with check (auth.uid() = id);

create policy "Users can update their own profile"
    on public.profiles for update
    using (auth.uid() = id);

create policy "Users can delete their own profile"
    on public.profiles for delete
    using (auth.uid() = id);

-- Public leaderboard WITHOUT PII. Definer-rights view (security_invoker = false)
-- reads across users but only exposes non-PII columns — email is never selected.
-- Top 100 only, no ids (20261202120000_narrow_leaderboard_view.sql).
drop view if exists public.leaderboard;
create view public.leaderboard
with (security_invoker = false) as
    select display_name, avatar_url, xp, level
    from public.profiles
    order by xp desc nulls last, level desc nulls last
    limit 100;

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

-- Create index for leaderboard queries
create index if not exists profiles_xp_idx on public.profiles (xp desc);

-- Function to automatically create a profile on user signup
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer set search_path = ''
as $$
begin
    insert into public.profiles (id, email, display_name)
    values (
        new.id,
        new.email,
        coalesce(nullif(trim(new.raw_user_meta_data->>'display_name'), ''), 'Agent')
    );
    return new;
end;
$$;

-- Trigger to call the function on user creation
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
    after insert on auth.users
    for each row execute procedure public.handle_new_user();


revoke all on function public.handle_new_user() from public, anon, authenticated;

create or replace function public.delete_own_account()
returns void language sql security definer set search_path = ''
as $$
    delete from auth.users where id = (select auth.uid());
$$;

revoke all on function public.delete_own_account() from public, anon, authenticated;
grant execute on function public.delete_own_account() to authenticated;

-- Supabase projects may provide broad default privileges on new public tables.
revoke all on public.profiles from public, anon, authenticated;
grant select, insert, update, delete on public.profiles to authenticated;
revoke all on public.leaderboard from public, anon, authenticated;
grant select on public.leaderboard to anon, authenticated;
revoke all on function public.my_leaderboard_rank() from public, anon, authenticated;
grant execute on function public.my_leaderboard_rank() to authenticated;
