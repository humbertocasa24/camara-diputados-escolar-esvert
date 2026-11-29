-- =====================================================================
-- Cámara de Diputados Escolar · Esquema completo (Supabase / PostgreSQL)
--
-- CÓMO USARLO
--   1. Supabase → SQL Editor → pega TODO este archivo → Run.
--      (Se puede volver a ejecutar sin perder datos.)
--   2. Crea tu cuenta de administrador general (ver el final del archivo).
--
-- SEGURIDAD (lo importante)
--   * Las tablas tienen RLS activado y NINGUNA política: desde el navegador
--     nadie puede leer ni escribir tablas directamente.
--   * Todo pasa por funciones (RPC) que validan el PIN y el cargo en el
--     servidor. Los PIN se guardan con hash (bcrypt), nunca en texto plano.
--   * 5 PIN incorrectos seguidos bloquean esa cuenta 5 minutos.
--   * NUNCA pongas PIN reales en este archivo si lo subes a GitHub.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------
-- TABLAS
-- ---------------------------------------------------------------------
create table if not exists public.parties (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  code text not null unique,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

create table if not exists public.deputies (
  id uuid primary key default gen_random_uuid(),
  full_name text not null,
  deputy_number text not null unique,
  party_id uuid references public.parties(id),
  pin_hash text not null,
  active boolean not null default true,
  created_at timestamptz not null default now()
);

-- Columnas nuevas (por si ya habías ejecutado el esquema anterior)
alter table public.deputies add column if not exists cargo text not null default 'diputado';
alter table public.deputies add column if not exists is_admin boolean not null default false;
alter table public.deputies add column if not exists admin_pin_hash text;
alter table public.deputies add column if not exists failed_attempts int not null default 0;
alter table public.deputies add column if not exists locked_until timestamptz;

do $$ begin
  alter table public.deputies
    add constraint deputies_cargo_check
    check (cargo in ('diputado', 'presidente', 'secretario'));
exception when duplicate_object then null; end $$;

-- Solo puede haber un presidente y un secretario activos
create unique index if not exists one_active_presidente
  on public.deputies (cargo) where cargo = 'presidente' and active;
create unique index if not exists one_active_secretario
  on public.deputies (cargo) where cargo = 'secretario' and active;

-- Sesiones de acceso (el token se guarda con hash)
create table if not exists public.app_sessions (
  token_hash text primary key,
  deputy_id uuid not null references public.deputies(id) on delete cascade,
  mode text not null check (mode in ('diputado', 'admin')),
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);

-- Sesiones legislativas
create table if not exists public.legislative_sessions (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  status text not null default 'abierta' check (status in ('abierta', 'cerrada')),
  opened_by uuid references public.deputies(id),
  opened_at timestamptz not null default now(),
  closed_at timestamptz
);
-- Solo una sesión abierta a la vez
create unique index if not exists one_open_session
  on public.legislative_sessions (status) where status = 'abierta';

-- Asistencia
create table if not exists public.attendance (
  session_id uuid not null references public.legislative_sessions(id) on delete cascade,
  deputy_id uuid not null references public.deputies(id),
  present boolean not null default false,
  marked_by uuid references public.deputies(id),
  marked_at timestamptz not null default now(),
  primary key (session_id, deputy_id)
);

-- Iniciativas
create table if not exists public.initiatives (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  description text not null default '',
  author_id uuid not null references public.deputies(id),
  session_id uuid references public.legislative_sessions(id),
  status text not null default 'propuesta' check (status in ('propuesta', 'en_votacion', 'cerrada')),
  result text check (result in ('aprobada', 'rechazada', 'empate')),
  created_at timestamptz not null default now(),
  voting_opened_at timestamptz,
  closed_at timestamptz
);

-- Votos (un voto por diputado e iniciativa; no se puede cambiar)
create table if not exists public.votes (
  initiative_id uuid not null references public.initiatives(id) on delete cascade,
  deputy_id uuid not null references public.deputies(id),
  choice text not null check (choice in ('favor', 'contra', 'abstencion')),
  voted_at timestamptz not null default now(),
  primary key (initiative_id, deputy_id)
);

-- ---------------------------------------------------------------------
-- RLS: tablas cerradas al navegador (solo accesibles vía funciones)
-- ---------------------------------------------------------------------
alter table public.parties enable row level security;
alter table public.deputies enable row level security;
alter table public.app_sessions enable row level security;
alter table public.legislative_sessions enable row level security;
alter table public.attendance enable row level security;
alter table public.initiatives enable row level security;
alter table public.votes enable row level security;

revoke all on table
  public.parties, public.deputies, public.app_sessions,
  public.legislative_sessions, public.attendance,
  public.initiatives, public.votes
from anon, authenticated;

-- ---------------------------------------------------------------------
-- FUNCIONES INTERNAS (no expuestas al navegador)
-- ---------------------------------------------------------------------
create or replace function public._auth(p_token text)
returns table (a_id uuid, a_mode text, a_cargo text, a_admin boolean)
language plpgsql security definer set search_path = public, extensions
as $$
begin
  return query
    select d.id, s.mode, d.cargo, d.is_admin
    from public.app_sessions s
    join public.deputies d on d.id = s.deputy_id
    where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex')
      and s.expires_at > now()
      and d.active
      and (s.mode = 'diputado' or d.is_admin);
  if not found then
    raise exception 'SESION_INVALIDA';
  end if;
end $$;

-- Mesa Directiva (presidente/secretario) o administrador en modo administración
create or replace function public._require_mesa(p_token text)
returns uuid
language plpgsql security definer set search_path = public, extensions
as $$
declare v record;
begin
  select * into v from public._auth(p_token);
  if not (v.a_mode = 'admin' or v.a_cargo in ('presidente', 'secretario')) then
    raise exception 'SIN_PERMISO';
  end if;
  return v.a_id;
end $$;

create or replace function public._require_admin(p_token text)
returns uuid
language plpgsql security definer set search_path = public, extensions
as $$
declare v record;
begin
  select * into v from public._auth(p_token);
  if v.a_mode <> 'admin' then
    raise exception 'SIN_PERMISO';
  end if;
  return v.a_id;
end $$;

-- ---------------------------------------------------------------------
-- ACCESO
-- ---------------------------------------------------------------------
-- Devuelve {ok:true, token, mode} o {ok:false, error}. No lanza excepciones
-- para que el conteo de intentos fallidos sí se guarde.
create or replace function public.app_login(p_number text, p_pin text, p_mode text default 'diputado')
returns jsonb
language plpgsql security definer set search_path = public, extensions
as $$
declare
  d public.deputies;
  ok boolean;
  tok text;
begin
  if p_mode not in ('diputado', 'admin') then
    return jsonb_build_object('ok', false, 'error', 'CREDENCIALES_INVALIDAS');
  end if;

  select * into d from public.deputies
  where deputy_number = upper(trim(coalesce(p_number, ''))) and active;

  if not found then
    perform pg_sleep(0.5);
    return jsonb_build_object('ok', false, 'error', 'CREDENCIALES_INVALIDAS');
  end if;

  if d.locked_until is not null and d.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'CUENTA_BLOQUEADA');
  end if;

  if p_mode = 'admin' then
    ok := d.is_admin and d.admin_pin_hash is not null
          and d.admin_pin_hash = crypt(coalesce(p_pin, ''), d.admin_pin_hash);
  else
    ok := d.pin_hash = crypt(coalesce(p_pin, ''), d.pin_hash);
  end if;

  if not coalesce(ok, false) then
    update public.deputies set
      failed_attempts = case when failed_attempts + 1 >= 5 then 0 else failed_attempts + 1 end,
      locked_until = case when failed_attempts + 1 >= 5 then now() + interval '5 minutes' else locked_until end
    where id = d.id;
    return jsonb_build_object('ok', false, 'error', 'CREDENCIALES_INVALIDAS');
  end if;

  update public.deputies set failed_attempts = 0, locked_until = null where id = d.id;
  delete from public.app_sessions where expires_at < now();

  tok := encode(gen_random_bytes(32), 'hex');
  insert into public.app_sessions (token_hash, deputy_id, mode, expires_at)
  values (encode(digest(tok, 'sha256'), 'hex'), d.id, p_mode, now() + interval '12 hours');

  return jsonb_build_object('ok', true, 'token', tok, 'mode', p_mode);
end $$;

create or replace function public.app_logout(p_token text)
returns void
language sql security definer set search_path = public, extensions
as $$
  delete from public.app_sessions
  where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
$$;

-- ---------------------------------------------------------------------
-- LECTURA: todo lo que la pantalla necesita, según el cargo
-- ---------------------------------------------------------------------
create or replace function public.app_snapshot(p_token text)
returns jsonb
language plpgsql security definer set search_path = public, extensions
as $$
declare
  v record;
  is_mesa boolean;
  res jsonb;
begin
  select * into v from public._auth(p_token);
  is_mesa := (v.a_mode = 'admin' or v.a_cargo in ('presidente', 'secretario'));

  res := jsonb_build_object(
    'me', (
      select jsonb_build_object(
        'id', d.id, 'name', d.full_name, 'number', d.deputy_number,
        'party', p.name, 'party_code', p.code, 'cargo', d.cargo,
        'is_admin', d.is_admin, 'mode', v.a_mode,
        'can_vote', (v.a_mode = 'diputado' and d.cargo = 'diputado'),
        'is_mesa', is_mesa,
        'is_admin_mode', (v.a_mode = 'admin'),
        'present_now', exists (
          select 1 from public.attendance a
          join public.legislative_sessions s on s.id = a.session_id
          where s.status = 'abierta' and a.deputy_id = d.id and a.present
        )
      )
      from public.deputies d
      left join public.parties p on p.id = d.party_id
      where d.id = v.a_id
    ),
    'active_session', (
      select to_jsonb(s) from public.legislative_sessions s where s.status = 'abierta'
    ),
    'sessions', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', s.id, 'title', s.title, 'status', s.status,
        'opened_at', s.opened_at, 'closed_at', s.closed_at,
        'attendance', coalesce((
          select jsonb_agg(jsonb_build_object(
            'deputy_id', a.deputy_id, 'name', dd.full_name, 'number', dd.deputy_number,
            'party_code', pp.code, 'cargo', dd.cargo, 'present', a.present
          ) order by dd.full_name)
          from public.attendance a
          join public.deputies dd on dd.id = a.deputy_id
          left join public.parties pp on pp.id = dd.party_id
          where a.session_id = s.id
        ), '[]'::jsonb)
      ) order by s.opened_at desc)
      from public.legislative_sessions s
    ), '[]'::jsonb),
    'initiatives', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', i.id, 'title', i.title, 'description', i.description,
        'author', da.full_name, 'author_cargo', da.cargo,
        'status', i.status, 'result', i.result, 'session_id', i.session_id,
        'created_at', i.created_at, 'closed_at', i.closed_at,
        'votes_cast', (select count(*) from public.votes x where x.initiative_id = i.id),
        -- Los totales solo se muestran cuando la votación está cerrada
        'favor', case when i.status = 'cerrada' then
          (select count(*) from public.votes x where x.initiative_id = i.id and x.choice = 'favor') end,
        'contra', case when i.status = 'cerrada' then
          (select count(*) from public.votes x where x.initiative_id = i.id and x.choice = 'contra') end,
        'abstencion', case when i.status = 'cerrada' then
          (select count(*) from public.votes x where x.initiative_id = i.id and x.choice = 'abstencion') end,
        'my_vote', (select x.choice from public.votes x where x.initiative_id = i.id and x.deputy_id = v.a_id),
        'votes', case when i.status = 'cerrada' then coalesce((
          select jsonb_agg(jsonb_build_object(
            'name', dv.full_name, 'party_code', pv.code, 'choice', x.choice
          ) order by dv.full_name)
          from public.votes x
          join public.deputies dv on dv.id = x.deputy_id
          left join public.parties pv on pv.id = dv.party_id
          where x.initiative_id = i.id
        ), '[]'::jsonb) else '[]'::jsonb end
      ) order by i.created_at desc)
      from public.initiatives i
      join public.deputies da on da.id = i.author_id
    ), '[]'::jsonb)
  );

  if is_mesa then
    res := res || jsonb_build_object('deputies', coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', d.id, 'name', d.full_name, 'number', d.deputy_number,
        'party_id', d.party_id, 'party_code', p.code, 'cargo', d.cargo,
        'is_admin', d.is_admin, 'active', d.active
      ) order by d.full_name)
      from public.deputies d
      left join public.parties p on p.id = d.party_id
      where d.active or v.a_mode = 'admin'
    ), '[]'::jsonb));
  end if;

  if v.a_mode = 'admin' then
    res := res || jsonb_build_object('parties', coalesce((
      select jsonb_agg(to_jsonb(p) order by p.name) from public.parties p
    ), '[]'::jsonb));
  end if;

  return res;
end $$;

-- ---------------------------------------------------------------------
-- ADMINISTRACIÓN (solo administrador general en modo administración)
-- ---------------------------------------------------------------------
create or replace function public.admin_save_party(p_token text, p_id uuid, p_name text, p_code text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  n text := trim(coalesce(p_name, ''));
  c text := upper(trim(coalesce(p_code, '')));
begin
  perform public._require_admin(p_token);
  if n = '' or c = '' then raise exception 'DATOS_INCOMPLETOS'; end if;

  if p_id is null then
    insert into public.parties (name, code) values (n, c);
  else
    update public.parties set name = n, code = c where id = p_id;
    if not found then raise exception 'NO_ENCONTRADO'; end if;
  end if;
exception when unique_violation then
  raise exception 'CODIGO_DUPLICADO';
end $$;

create or replace function public.admin_set_party_active(p_token text, p_id uuid, p_active boolean)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
begin
  perform public._require_admin(p_token);
  update public.parties set active = p_active where id = p_id;
  if not found then raise exception 'NO_ENCONTRADO'; end if;

  -- Al desactivar un partido se desactivan sus diputados (menos los administradores)
  if not p_active then
    with t as (
      update public.deputies set active = false, cargo = 'diputado'
      where party_id = p_id and not is_admin
      returning id
    )
    delete from public.app_sessions where deputy_id in (select id from t);
  end if;
end $$;

create or replace function public.admin_save_deputy(
  p_token text, p_id uuid, p_name text, p_number text, p_party uuid,
  p_cargo text, p_is_admin boolean, p_pin text, p_admin_pin text
)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  n text := trim(coalesce(p_name, ''));
  num text := upper(trim(coalesce(p_number, '')));
  adm boolean := coalesce(p_is_admin, false);
  cur public.deputies;
  other_admins int;
begin
  perform public._require_admin(p_token);

  if n = '' or num = '' then raise exception 'DATOS_INCOMPLETOS'; end if;
  if p_cargo not in ('diputado', 'presidente', 'secretario') then raise exception 'CARGO_INVALIDO'; end if;
  if coalesce(p_pin, '') <> '' and length(p_pin) < 4 then raise exception 'PIN_CORTO'; end if;
  if coalesce(p_admin_pin, '') <> '' and length(p_admin_pin) < 6 then raise exception 'PIN_ADMIN_CORTO'; end if;

  if p_id is null then
    if coalesce(p_pin, '') = '' then raise exception 'PIN_REQUERIDO'; end if;
    if adm and coalesce(p_admin_pin, '') = '' then raise exception 'PIN_ADMIN_REQUERIDO'; end if;

    -- Si ya hay presidente/secretario, el anterior pasa a diputado
    if p_cargo <> 'diputado' then
      update public.deputies set cargo = 'diputado' where cargo = p_cargo and active;
    end if;

    insert into public.deputies (full_name, deputy_number, party_id, cargo, is_admin, pin_hash, admin_pin_hash)
    values (
      n, num, p_party, p_cargo, adm,
      crypt(p_pin, gen_salt('bf', 10)),
      case when adm then crypt(p_admin_pin, gen_salt('bf', 10)) end
    );
  else
    select * into cur from public.deputies where id = p_id;
    if not found then raise exception 'NO_ENCONTRADO'; end if;

    if cur.is_admin and not adm then
      select count(*) into other_admins from public.deputies
      where is_admin and active and id <> p_id;
      if other_admins = 0 then raise exception 'ULTIMO_ADMIN'; end if;
    end if;
    if adm and cur.admin_pin_hash is null and coalesce(p_admin_pin, '') = '' then
      raise exception 'PIN_ADMIN_REQUERIDO';
    end if;

    if p_cargo <> 'diputado' and cur.active then
      update public.deputies set cargo = 'diputado'
      where cargo = p_cargo and active and id <> p_id;
    end if;

    update public.deputies set
      full_name = n,
      deputy_number = num,
      party_id = p_party,
      cargo = case when cur.active then p_cargo else 'diputado' end,
      is_admin = adm,
      pin_hash = case when coalesce(p_pin, '') <> '' then crypt(p_pin, gen_salt('bf', 10)) else pin_hash end,
      admin_pin_hash = case
        when not adm then null
        when coalesce(p_admin_pin, '') <> '' then crypt(p_admin_pin, gen_salt('bf', 10))
        else admin_pin_hash end,
      failed_attempts = 0,
      locked_until = null
    where id = p_id;

    -- Si cambió algún PIN, se cierran sus sesiones abiertas
    if coalesce(p_pin, '') <> '' or coalesce(p_admin_pin, '') <> '' then
      delete from public.app_sessions where deputy_id = p_id;
    end if;
  end if;
exception when unique_violation then
  raise exception 'NUMERO_DUPLICADO';
end $$;

create or replace function public.admin_set_deputy_active(p_token text, p_id uuid, p_active boolean)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  cur public.deputies;
  other_admins int;
begin
  perform public._require_admin(p_token);
  select * into cur from public.deputies where id = p_id;
  if not found then raise exception 'NO_ENCONTRADO'; end if;

  if not p_active and cur.is_admin then
    select count(*) into other_admins from public.deputies
    where is_admin and active and id <> p_id;
    if other_admins = 0 then raise exception 'ULTIMO_ADMIN'; end if;
  end if;

  update public.deputies set
    active = p_active,
    cargo = case when p_active then cargo else 'diputado' end
  where id = p_id;

  if not p_active then
    delete from public.app_sessions where deputy_id = p_id;
  end if;
end $$;

-- ---------------------------------------------------------------------
-- SESIONES Y ASISTENCIA (Mesa Directiva o administrador)
-- ---------------------------------------------------------------------
create or replace function public.session_open(p_token text, p_title text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  me_id uuid;
  sid uuid;
  t text := trim(coalesce(p_title, ''));
begin
  me_id := public._require_mesa(p_token);
  if t = '' then raise exception 'DATOS_INCOMPLETOS'; end if;
  if exists (select 1 from public.legislative_sessions where status = 'abierta') then
    raise exception 'YA_HAY_SESION';
  end if;

  insert into public.legislative_sessions (title, opened_by)
  values (left(t, 200), me_id) returning id into sid;

  -- Todos los diputados activos quedan como "ausentes" hasta pasar lista
  insert into public.attendance (session_id, deputy_id, present, marked_by)
  select sid, d.id, false, me_id from public.deputies d where d.active;
exception when unique_violation then
  raise exception 'YA_HAY_SESION';
end $$;

create or replace function public.session_close(p_token text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare sid uuid;
begin
  perform public._require_mesa(p_token);
  select id into sid from public.legislative_sessions where status = 'abierta';
  if not found then raise exception 'NO_HAY_SESION'; end if;

  if exists (select 1 from public.initiatives where session_id = sid and status = 'en_votacion') then
    raise exception 'HAY_VOTACION_ABIERTA';
  end if;

  update public.legislative_sessions set status = 'cerrada', closed_at = now() where id = sid;
end $$;

create or replace function public.attendance_set(p_token text, p_session uuid, p_deputy uuid, p_present boolean)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare me_id uuid;
begin
  me_id := public._require_mesa(p_token);
  if not exists (select 1 from public.legislative_sessions where id = p_session and status = 'abierta') then
    raise exception 'SESION_CERRADA';
  end if;
  if not exists (select 1 from public.deputies where id = p_deputy and active) then
    raise exception 'NO_ENCONTRADO';
  end if;

  insert into public.attendance (session_id, deputy_id, present, marked_by)
  values (p_session, p_deputy, coalesce(p_present, false), me_id)
  on conflict (session_id, deputy_id) do update
    set present = excluded.present, marked_by = excluded.marked_by, marked_at = now();
end $$;

-- ---------------------------------------------------------------------
-- INICIATIVAS Y VOTACIÓN
-- ---------------------------------------------------------------------
-- Cualquier persona con acceso (diputado, mesa o administrador) puede presentar
create or replace function public.initiative_create(p_token text, p_title text, p_description text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  v record;
  t text := trim(coalesce(p_title, ''));
begin
  select * into v from public._auth(p_token);
  if length(t) < 5 then raise exception 'TITULO_CORTO'; end if;

  insert into public.initiatives (title, description, author_id)
  values (left(t, 200), left(trim(coalesce(p_description, '')), 2000), v.a_id);
end $$;

create or replace function public.initiative_open_vote(p_token text, p_id uuid)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  sid uuid;
  ini public.initiatives;
begin
  perform public._require_mesa(p_token);
  select id into sid from public.legislative_sessions where status = 'abierta';
  if not found then raise exception 'NO_HAY_SESION'; end if;

  select * into ini from public.initiatives where id = p_id for update;
  if not found then raise exception 'NO_ENCONTRADO'; end if;
  if ini.status <> 'propuesta' then raise exception 'ESTADO_INVALIDO'; end if;
  if exists (select 1 from public.initiatives where status = 'en_votacion') then
    raise exception 'YA_HAY_VOTACION';
  end if;

  update public.initiatives
  set status = 'en_votacion', session_id = sid, voting_opened_at = now()
  where id = p_id;
end $$;

-- Resultado por mayoría simple de votos emitidos (las abstenciones no cuentan)
create or replace function public.initiative_close_vote(p_token text, p_id uuid)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  ini public.initiatives;
  f int;
  c int;
begin
  perform public._require_mesa(p_token);

  select * into ini from public.initiatives where id = p_id for update;
  if not found then raise exception 'NO_ENCONTRADO'; end if;
  if ini.status <> 'en_votacion' then raise exception 'ESTADO_INVALIDO'; end if;

  select count(*) filter (where choice = 'favor'),
         count(*) filter (where choice = 'contra')
  into f, c
  from public.votes where initiative_id = p_id;

  update public.initiatives set
    status = 'cerrada',
    closed_at = now(),
    result = case when f > c then 'aprobada' when c > f then 'rechazada' else 'empate' end
  where id = p_id;
end $$;

-- Solo diputados (sin cargo de mesa) en modo diputado, presentes en la sesión
create or replace function public.vote_cast(p_token text, p_initiative uuid, p_choice text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
declare
  v record;
  ini public.initiatives;
begin
  select * into v from public._auth(p_token);
  if not (v.a_mode = 'diputado' and v.a_cargo = 'diputado') then
    raise exception 'NO_PUEDE_VOTAR';
  end if;
  if p_choice not in ('favor', 'contra', 'abstencion') then
    raise exception 'VOTO_INVALIDO';
  end if;

  select * into ini from public.initiatives where id = p_initiative for share;
  if not found then raise exception 'NO_ENCONTRADO'; end if;
  if ini.status <> 'en_votacion' then raise exception 'VOTACION_CERRADA'; end if;

  if not exists (
    select 1 from public.attendance
    where session_id = ini.session_id and deputy_id = v.a_id and present
  ) then
    raise exception 'NO_PRESENTE';
  end if;

  insert into public.votes (initiative_id, deputy_id, choice)
  values (p_initiative, v.a_id, p_choice);
exception when unique_violation then
  raise exception 'YA_VOTO';
end $$;

-- ---------------------------------------------------------------------
-- CREAR EL PRIMER ADMINISTRADOR (solo se puede usar una vez)
-- ---------------------------------------------------------------------
create or replace function public.bootstrap_admin(p_number text, p_name text, p_pin text, p_admin_pin text)
returns void
language plpgsql security definer set search_path = public, extensions
as $$
begin
  if exists (select 1 from public.deputies where is_admin) then
    raise exception 'YA_EXISTE_ADMIN';
  end if;
  if length(coalesce(p_pin, '')) < 4 or length(coalesce(p_admin_pin, '')) < 6 then
    raise exception 'PIN_CORTO';
  end if;

  insert into public.deputies (full_name, deputy_number, cargo, is_admin, pin_hash, admin_pin_hash)
  values (
    trim(p_name), upper(trim(p_number)), 'diputado', true,
    crypt(p_pin, gen_salt('bf', 10)), crypt(p_admin_pin, gen_salt('bf', 10))
  );
end $$;

-- ---------------------------------------------------------------------
-- PERMISOS DE EJECUCIÓN
-- ---------------------------------------------------------------------
revoke execute on function
  public._auth(text), public._require_mesa(text), public._require_admin(text),
  public.bootstrap_admin(text, text, text, text)
from public, anon, authenticated;

grant execute on function
  public.app_login(text, text, text),
  public.app_logout(text),
  public.app_snapshot(text),
  public.admin_save_party(text, uuid, text, text),
  public.admin_set_party_active(text, uuid, boolean),
  public.admin_save_deputy(text, uuid, text, text, uuid, text, boolean, text, text),
  public.admin_set_deputy_active(text, uuid, boolean),
  public.session_open(text, text),
  public.session_close(text),
  public.attendance_set(text, uuid, uuid, boolean),
  public.initiative_create(text, text, text),
  public.initiative_open_vote(text, uuid),
  public.initiative_close_vote(text, uuid),
  public.vote_cast(text, uuid, text)
to anon, authenticated;

notify pgrst, 'reload schema';

-- =====================================================================
-- PASO FINAL (una sola vez): crea tu cuenta de administrador general.
--   1. Quita los "--" de la línea de abajo.
--   2. Cambia número, nombre y los DOS PIN (el de diputado mínimo 4
--      caracteres y el de administrador mínimo 6).
--   3. Ejecuta SOLO esa línea en el SQL Editor.
--   4. Vuelve a ponerle "--" y NO subas tus PIN reales a GitHub.
-- =====================================================================
-- select public.bootstrap_admin('A-001', 'Tu nombre completo', 'PIN-DIPUTADO', 'PIN-ADMIN-LARGO');
