-- Run once in Supabase SQL Editor. Email confirmation is disabled for this
-- dedicated project because account identifiers use the reserved .invalid domain.
begin;
create table if not exists public.intendant_account_data (
  user_id uuid primary key references auth.users(id) on delete cascade,
  payload jsonb not null check (jsonb_typeof(payload)='object' and octet_length(payload::text)<=1048576),
  version bigint not null default 1 check(version>0),
  updated_at timestamptz not null default now()
);
alter table public.intendant_account_data enable row level security;
revoke all on public.intendant_account_data from public, anon, authenticated;
grant select,insert,update,delete on public.intendant_account_data to authenticated;
drop policy if exists intendant_account_own on public.intendant_account_data;
create policy intendant_account_own on public.intendant_account_data for all to authenticated
  using (user_id=(select auth.uid()) and coalesce((select (auth.jwt()->>'is_anonymous')::boolean),true)=false)
  with check (user_id=(select auth.uid()) and coalesce((select (auth.jwt()->>'is_anonymous')::boolean),true)=false);
commit;
