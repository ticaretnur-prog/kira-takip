-- =====================================================================
--  KIRA TAKİP – Supabase kurulum betiği
--  Supabase panelinde: SQL Editor → New query → bu dosyanın TAMAMINI
--  yapıştırın → Run. Birden fazla kez çalıştırmak güvenlidir.
--
--  Güvenlik modeli:
--   * Tablolara tarayıcıdan doğrudan YAZILAMAZ; yazma yalnızca aşağıdaki
--     fonksiyonlarla olur ve her fonksiyon yetkiyi kendisi kontrol eder.
--   * Veriyi yalnızca "aktif" kullanıcılar okuyabilir; değiştirebilen
--     tek rol "admin" (yönetici). Yeni kullanıcılar PASİF başlar.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- TABLOLAR ----------
create table if not exists public.profiles (
  id          uuid primary key references auth.users(id) on delete cascade,
  email       text not null,
  name        text not null default '',
  role        text not null default 'viewer' check (role in ('admin','viewer')),
  active      boolean not null default false,
  created_at  timestamptz not null default now()
);

create table if not exists public.app_state (
  id               int primary key default 1 check (id = 1),
  data             jsonb not null,
  version          int not null default 0,
  updated_at       timestamptz not null default now(),
  updated_by       uuid references auth.users(id) on delete set null,
  updated_by_name  text
);

create table if not exists public.access_log (
  id       bigserial primary key,
  user_id  uuid references auth.users(id) on delete set null,
  event    text not null,
  detail   text,
  at       timestamptz not null default now()
);

alter table public.profiles   enable row level security;
alter table public.app_state  enable row level security;
alter table public.access_log enable row level security;

-- Tarayıcıdan (anon / authenticated) doğrudan yazma yetkisi yok; sadece okuma
revoke all on public.profiles, public.app_state, public.access_log from anon, authenticated;
grant select on public.profiles, public.app_state, public.access_log to authenticated;
revoke all on sequence public.access_log_id_seq from anon, authenticated;

-- ---------- YARDIMCI FONKSİYONLAR ----------
create or replace function public.is_member() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and active);
$$;

create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and active and role = 'admin');
$$;

-- ---------- OKUMA KURALLARI (RLS) ----------
drop policy if exists profil_oku on public.profiles;
create policy profil_oku on public.profiles for select to authenticated
  using (id = auth.uid() or public.is_admin());

drop policy if exists veri_oku on public.app_state;
create policy veri_oku on public.app_state for select to authenticated
  using (public.is_member());

drop policy if exists kayit_oku on public.access_log;
create policy kayit_oku on public.access_log for select to authenticated
  using (public.is_admin());

-- ---------- YENİ KULLANICI → PROFİL (pasif izleyici olarak) ----------
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  insert into public.profiles (id, email, name)
  values (new.id, coalesce(new.email, ''), coalesce(nullif(new.raw_user_meta_data->>'name', ''), split_part(coalesce(new.email, ''), '@', 1)))
  on conflict (id) do nothing;
  return new;
end $$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- Daha önce oluşturulmuş kullanıcılar için profil
insert into public.profiles (id, email, name)
select id, coalesce(email, ''), split_part(coalesce(email, ''), '@', 1) from auth.users
on conflict (id) do nothing;

-- ---------- VERİ KAYDETME (yalnızca yönetici, sürüm kontrollü) ----------
create or replace function public.save_state(p_data jsonb, p_version int) returns int
language plpgsql security definer set search_path = public as $$
declare cur int; nm text;
begin
  if not public.is_admin() then raise exception 'yetki yok' using errcode = '42501'; end if;
  if p_data is null or jsonb_typeof(p_data->'tenants') <> 'array' or jsonb_typeof(p_data->'payments') <> 'array' then
    raise exception 'gecersiz veri' using errcode = '22023';
  end if;
  select name into nm from public.profiles where id = auth.uid();
  select version into cur from public.app_state where id = 1 for update;
  if cur is null then
    if p_version <> 0 then raise exception 'cakisma' using errcode = '40001'; end if;
    insert into public.app_state (id, data, version, updated_at, updated_by, updated_by_name)
    values (1, p_data, 1, now(), auth.uid(), nm);
    cur := 0;
  else
    if cur <> p_version then raise exception 'cakisma' using errcode = '40001'; end if;
    update public.app_state set data = p_data, version = cur + 1, updated_at = now(),
           updated_by = auth.uid(), updated_by_name = nm where id = 1;
  end if;
  insert into public.access_log (user_id, event) values (auth.uid(), 'save');
  return cur + 1;
end $$;

-- ---------- ERİŞİM KAYDI ----------
create or replace function public.log_event(p_event text, p_detail text default null) returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null or p_event not in ('login', 'logout') then return; end if;
  insert into public.access_log (user_id, event, detail) values (auth.uid(), p_event, left(p_detail, 200));
end $$;

-- ---------- KULLANICI YÖNETİMİ (yalnızca yönetici) ----------
create or replace function public.admin_list_users()
returns table (id uuid, email text, name text, role text, active boolean, created_at timestamptz, last_sign_in_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'yetki yok' using errcode = '42501'; end if;
  return query
    select p.id, p.email, p.name, p.role, p.active, p.created_at, u.last_sign_in_at
    from public.profiles p join auth.users u on u.id = p.id
    order by p.role, p.active desc, p.name;
end $$;

create or replace function public.admin_update_user(p_id uuid, p_name text default null, p_role text default null, p_active boolean default null)
returns void
language plpgsql security definer set search_path = public as $$
declare admins int;
begin
  if not public.is_admin() then raise exception 'yetki yok' using errcode = '42501'; end if;
  if p_id = auth.uid() and (p_role is not null or p_active is not null) then
    raise exception 'Kendi rolünüzü veya durumunuzu değiştiremezsiniz.' using errcode = '22023';
  end if;
  -- Bu kurulumda tek yönetici vardır; program içinden kimse yönetici yapılamaz.
  if p_role is not null and p_role <> 'viewer' then
    raise exception 'Bu programda yalnızca bir yönetici olabilir; kullanıcılar sadece izleyici olabilir.' using errcode = '22023';
  end if;
  update public.profiles set
    name   = coalesce(nullif(trim(p_name), ''), name),
    role   = coalesce(p_role, role),
    active = coalesce(p_active, active)
  where id = p_id;
  select count(*) into admins from public.profiles where role = 'admin' and active;
  if admins < 1 then raise exception 'En az bir aktif yönetici kalmalı.' using errcode = '22023'; end if;
  if (select count(*) from public.profiles where role = 'viewer' and active) > 4 then
    raise exception 'En fazla 4 aktif izleyici olabilir. Önce birini pasifleştirin.' using errcode = '22023';
  end if;
  insert into public.access_log (user_id, event, detail)
  values (auth.uid(), 'user_update', (select email from public.profiles where id = p_id) ||
          coalesce(' rol=' || p_role, '') || coalesce(' aktif=' || p_active::text, '') || coalesce(' ad=' || p_name, ''));
end $$;

create or replace function public.admin_set_password(p_id uuid, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
begin
  if not public.is_admin() then raise exception 'yetki yok' using errcode = '42501'; end if;
  if length(coalesce(p_password, '')) < 8 or p_password !~ '[0-9]' or p_password !~ '[[:alpha:]]' then
    raise exception 'Şifre en az 8 karakter olmalı ve harf ile rakam içermeli.' using errcode = '22023';
  end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now()
  where id = p_id;
  insert into public.access_log (user_id, event, detail)
  values (auth.uid(), 'user_resetpw', (select email from public.profiles where id = p_id));
end $$;

create or replace function public.admin_logs()
returns table (at timestamptz, event text, detail text, name text, email text)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'yetki yok' using errcode = '42501'; end if;
  return query
    select l.at, l.event, l.detail, p.name, p.email
    from public.access_log l left join public.profiles p on p.id = l.user_id
    order by l.id desc limit 300;
end $$;

-- ---------- FONKSİYON İZİNLERİ ----------
revoke execute on function public.is_member(), public.is_admin(), public.save_state(jsonb, int),
  public.log_event(text, text), public.admin_list_users(), public.admin_update_user(uuid, text, text, boolean),
  public.admin_set_password(uuid, text), public.admin_logs(), public.handle_new_user() from public, anon;
grant execute on function public.is_member(), public.is_admin(), public.save_state(jsonb, int),
  public.log_event(text, text), public.admin_list_users(), public.admin_update_user(uuid, text, text, boolean),
  public.admin_set_password(uuid, text), public.admin_logs() to authenticated;

-- =====================================================================
--  SON ADIM (ayrı çalıştırın): Authentication → Users bölümünden KENDİ
--  hesabınızı oluşturduktan sonra aşağıdaki satırdaki e-postayı kendi
--  e-postanızla değiştirip yalnızca o satırı çalıştırın:
--
--  update public.profiles set role = 'admin', active = true, name = 'Adınız Soyadınız' where email = 'sizin@eposta.com';
-- =====================================================================
