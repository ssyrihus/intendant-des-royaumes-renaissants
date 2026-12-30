-- Let every application user manage shared observations.
-- Anonymous application sessions use Supabase's authenticated database role.
begin;
alter table public.observations enable row level security;

grant select on public.observations to anon, authenticated;
grant insert on public.observations to authenticated;
grant delete on public.observations to authenticated;

revoke update on public.observations from public, anon, authenticated;
revoke update (id, author_id, created_at) on public.observations from public, anon, authenticated;
grant update (village, product, kind, price, quantity, observed)
  on public.observations to authenticated;

drop policy if exists intendant_public_observation_update on public.observations;
create policy intendant_public_observation_update on public.observations
  for update to authenticated using (true) with check (true);

drop policy if exists intendant_public_observation_delete on public.observations;
create policy intendant_public_observation_delete on public.observations
  for delete to authenticated using (true);
commit;
