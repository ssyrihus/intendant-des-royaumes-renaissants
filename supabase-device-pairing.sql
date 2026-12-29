-- Run once in the Supabase SQL editor for L’Intendant des Royaumes.
begin;
create schema if not exists intendant_private;
revoke all on schema intendant_private from public, anon, authenticated;
create table if not exists intendant_private.pair_codes (
  owner_id uuid primary key, code_hash bytea not null unique, expires_at timestamptz not null
);
create table if not exists intendant_private.device_access (
  owner_id uuid not null, member_id uuid not null, primary key(owner_id, member_id)
);
alter table intendant_private.pair_codes enable row level security;
alter table intendant_private.device_access enable row level security;
revoke all on all tables in schema intendant_private from public, anon, authenticated;

create or replace function public.intendant_can_manage(p_owner uuid)
returns boolean language sql stable security definer set search_path = '' as $$
  select auth.uid() is not null and (p_owner = auth.uid() or exists (
    select 1 from intendant_private.device_access d where d.owner_id=p_owner and d.member_id=auth.uid()
  ));
$$;
create or replace function public.intendant_my_owners()
returns setof uuid language sql stable security definer set search_path = '' as $$
  select auth.uid() where auth.uid() is not null union
  select d.owner_id from intendant_private.device_access d where d.member_id=auth.uid();
$$;
create or replace function public.intendant_create_pair()
returns text language plpgsql security definer set search_path = '' as $$
declare u uuid := auth.uid(); c text := pg_catalog.gen_random_uuid()::text;
begin
  if u is null then raise exception 'Connexion requise'; end if;
  insert into intendant_private.pair_codes(owner_id,code_hash,expires_at)
    values(u,pg_catalog.sha256(pg_catalog.convert_to(c,'UTF8')),pg_catalog.now()+interval '10 minutes')
    on conflict(owner_id) do update set code_hash=excluded.code_hash,expires_at=excluded.expires_at;
  return c;
end;
$$;
create or replace function public.intendant_redeem_pair(p_code text)
returns boolean language plpgsql security definer set search_path = '' as $$
declare u uuid := auth.uid(); o uuid;
begin
  if u is null then raise exception 'Connexion requise'; end if;
  delete from intendant_private.pair_codes
    where code_hash=pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.lower(pg_catalog.btrim(p_code)),'UTF8'))
      and expires_at>pg_catalog.now() returning owner_id into o;
  if o is null then raise exception 'Code invalide ou expiré'; end if;
  if o<>u then
    insert into intendant_private.device_access(owner_id,member_id) values(o,u) on conflict do nothing;
  end if;
  return true;
end;
$$;
create or replace function public.intendant_immutable_author()
returns trigger language plpgsql set search_path = '' as $$
begin
  if new.author_id is distinct from old.author_id then raise exception 'Auteur non modifiable'; end if;
  return new;
end;
$$;
create or replace function public.intendant_revoke_devices()
returns boolean language plpgsql security definer set search_path = '' as $$
declare u uuid := auth.uid();
begin
  if u is null then raise exception 'Connexion requise'; end if;
  delete from intendant_private.device_access where owner_id=u;
  delete from intendant_private.pair_codes where owner_id=u;
  return true;
end;
$$;
revoke all on function public.intendant_can_manage(uuid), public.intendant_my_owners(),
  public.intendant_create_pair(), public.intendant_redeem_pair(text),
  public.intendant_immutable_author(), public.intendant_revoke_devices() from public, anon, authenticated;
grant execute on function public.intendant_can_manage(uuid), public.intendant_my_owners(),
  public.intendant_create_pair(), public.intendant_redeem_pair(text), public.intendant_revoke_devices() to authenticated;
create trigger intendant_immutable_author before update on public.observations
  for each row execute function public.intendant_immutable_author();
create policy intendant_device_update on public.observations for update to authenticated
  using (public.intendant_can_manage(author_id))
  with check (public.intendant_can_manage(author_id) and observed >= current_date-365 and observed <= current_date+1);
create policy intendant_device_delete on public.observations for delete to authenticated
  using (public.intendant_can_manage(author_id));
commit;
