-- =====================================================================
-- SHOP HUY VIP — thiết lập máy chủ Supabase
-- Cách dùng: Supabase → SQL Editor → New query → dán toàn bộ file này → Run.
-- Chạy lại nhiều lần vẫn an toàn.
-- =====================================================================

-- 1) Hồ sơ người dùng (mật khẩu do Supabase Auth giữ, KHÔNG nằm ở đây)
create table if not exists public.profiles (
  id uuid primary key,
  email text not null,
  name text not null default '',
  phone text not null default '',
  social text not null default '',
  role text not null default 'user' check (role in ('user','admin','owner')),
  status text not null default 'active' check (status in ('active','blocked')),
  blocked_reason text not null default '',
  linked boolean not null default true,      -- false = hồ sơ do Admin tạo, khách chưa đăng ký
  created_at timestamptz not null default now()
);
create unique index if not exists profiles_email_key on public.profiles (lower(email));

-- 2) Dữ liệu shop: mỗi bản ghi (sản phẩm, đơn, giao dịch...) là một dòng
create table if not exists public.docs (
  kind text not null,
  id text not null,
  owner uuid,
  data jsonb not null default '{}'::jsonb,
  deleted boolean not null default false,
  updated_at timestamptz not null default clock_timestamp(),
  primary key (kind, id)
);
create index if not exists docs_updated_idx on public.docs (updated_at);
create index if not exists docs_owner_idx on public.docs (owner);

-- 3) Hàm phụ
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select coalesce((select role from public.profiles where id = auth.uid() and status = 'active'), 'anon')
$$;
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select public.my_role() in ('admin','owner')
$$;
create or replace function public.has_owner() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where role = 'owner' and status = 'active')
$$;
-- Người đăng ký đầu tiên bấm "Thiết lập Owner" sẽ thành Owner (chỉ khi chưa có Owner)
create or replace function public.claim_owner() returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Cần đăng nhập.'; end if;
  if exists (select 1 from public.profiles where role = 'owner') then raise exception 'Shop đã có Owner.'; end if;
  perform set_config('app.bypass', '1', true);
  update public.profiles set role = 'owner' where id = auth.uid();
end $$;
grant execute on function public.has_owner() to anon, authenticated;
grant execute on function public.claim_owner() to authenticated;

-- 4) Tự tạo hồ sơ khi có người đăng ký (và nối với hồ sơ Admin đã tạo trước theo email)
create or replace function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = public as $$
declare old_id uuid;
begin
  perform set_config('app.bypass', '1', true);
  select id into old_id from public.profiles where lower(email) = lower(new.email) and linked = false limit 1;
  if old_id is not null then
    update public.docs set owner = new.id,
      data = case when kind = 'order' then jsonb_set(data, '{userId}', to_jsonb(new.id::text))
                  when kind = 'notification' then jsonb_set(data, '{owner}', to_jsonb(new.id::text))
                  else data end
      where owner = old_id;
    update public.profiles set id = new.id, linked = true, email = new.email,
      name = case when name = '' then coalesce(new.raw_user_meta_data->>'name', '') else name end
      where id = old_id;
  else
    insert into public.profiles (id, email, name, phone)
    values (new.id, new.email, coalesce(new.raw_user_meta_data->>'name', ''), coalesce(new.raw_user_meta_data->>'phone', ''))
    on conflict (id) do nothing;
  end if;
  return new;
end $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- 5) Chặn sửa hồ sơ trái phép
create or replace function public.guard_profile() returns trigger
language plpgsql security definer set search_path = public as $$
declare r text;
begin
  if current_setting('app.bypass', true) = '1' or auth.uid() is null then return new; end if;
  r := public.my_role();
  if r = 'owner' then
    if old.role = 'owner' and (new.role <> 'owner' or new.status = 'blocked')
       and not exists (select 1 from public.profiles where role = 'owner' and status = 'active' and id <> old.id) then
      raise exception 'Phải luôn còn ít nhất một Owner đang hoạt động.';
    end if;
    return new;
  end if;
  if r = 'admin' then
    if new.role <> old.role then raise exception 'Chỉ Owner được đổi quyền.'; end if;
    if old.role <> 'user' and old.id <> auth.uid() then raise exception 'Chỉ Owner được quản lý tài khoản Admin.'; end if;
    if old.id = auth.uid() and new.status <> old.status then raise exception 'Không thể tự khóa tài khoản của bạn.'; end if;
    return new;
  end if;
  if old.id <> auth.uid() then raise exception 'Bạn không có quyền sửa hồ sơ này.'; end if;
  if new.role <> old.role or new.status <> old.status or new.blocked_reason <> old.blocked_reason
     or new.email <> old.email or new.id <> old.id or new.linked <> old.linked then
    raise exception 'Bạn không được sửa trường này.';
  end if;
  return new;
end $$;
drop trigger if exists guard_profile_trg on public.profiles;
create trigger guard_profile_trg before update on public.profiles
  for each row execute function public.guard_profile();

alter table public.profiles enable row level security;
drop policy if exists profiles_select on public.profiles;
drop policy if exists profiles_update on public.profiles;
drop policy if exists profiles_insert on public.profiles;
create policy profiles_select on public.profiles for select using (id = auth.uid() or public.is_admin());
create policy profiles_update on public.profiles for update using (id = auth.uid() or public.is_admin()) with check (id = auth.uid() or public.is_admin());
create policy profiles_insert on public.profiles for insert with check (public.is_admin() and linked = false);

-- 6) Chặn khách tự sửa đơn/tiền
create or replace function public.guard_docs() returns trigger
language plpgsql security definer set search_path = public as $$
declare existed boolean; old_row public.docs;
begin
  new.updated_at := clock_timestamp();
  if auth.uid() is null or public.is_admin() then return new; end if;
  if new.kind not in ('order','transaction','notification') then raise exception 'Bạn không có quyền sửa dữ liệu này.'; end if;
  if new.owner is distinct from auth.uid() then raise exception 'Dữ liệu này thuộc tài khoản khác.'; end if;
  select * into old_row from public.docs where kind = new.kind and id = new.id;
  existed := found;
  if new.kind = 'order' then
    if new.data->>'userId' is distinct from auth.uid()::text then raise exception 'Đơn hàng không thuộc tài khoản này.'; end if;
    if not existed then
      if coalesce(new.data->>'paymentStatus','') <> 'pending' or coalesce(new.data->>'status','') <> 'awaiting_payment'
         or coalesce((new.data->>'paidAmount')::numeric, 0) <> 0 or coalesce(new.data->>'refundStatus','none') <> 'none' then
        raise exception 'Đơn mới phải ở trạng thái chờ thanh toán.';
      end if;
    else
      if new.data->>'total' is distinct from old_row.data->>'total'
         or new.data->>'paidAmount' is distinct from old_row.data->>'paidAmount' then
        raise exception 'Không được sửa số tiền của đơn.';
      end if;
      if old_row.data->>'paymentStatus' = 'paid' or old_row.data->>'status' in ('processing','completed','cancelled') then
        if new.data->>'paymentStatus' is distinct from old_row.data->>'paymentStatus'
           or new.data->>'status' is distinct from old_row.data->>'status'
           or coalesce(new.data->>'refundStatus','none') not in ('none','requested') then
          raise exception 'Đơn đã được xử lý, không thể sửa.';
        end if;
      else
        if coalesce(new.data->>'status','') not in ('awaiting_payment','awaiting_confirm','cancelled')
           or (coalesce(new.data->>'paymentStatus','') not in ('pending','reported')
               and new.data->>'paymentStatus' is distinct from old_row.data->>'paymentStatus') then
          raise exception 'Bạn không thể tự xác nhận thanh toán. Hãy chờ Admin.';
        end if;
      end if;
    end if;
  elsif new.kind = 'transaction' then
    if not existed then
      if coalesce(new.data->>'status','') not in ('pending','reported') or coalesce(new.data->>'type','') <> 'payment' then
        raise exception 'Giao dịch mới phải ở trạng thái chờ.';
      end if;
    else
      if new.data->>'amount' is distinct from old_row.data->>'amount' then raise exception 'Không được sửa số tiền giao dịch.'; end if;
      if old_row.data->>'status' not in ('pending','reported') or coalesce(new.data->>'status','') not in ('pending','reported','cancelled') then
        raise exception 'Giao dịch đã được xử lý, không thể sửa.';
      end if;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists guard_docs_trg on public.docs;
create trigger guard_docs_trg before insert or update on public.docs
  for each row execute function public.guard_docs();

alter table public.docs enable row level security;
drop policy if exists docs_select on public.docs;
drop policy if exists docs_insert on public.docs;
drop policy if exists docs_update on public.docs;
create policy docs_select on public.docs for select using (
  kind in ('settings','product','category','coupon','announcement')
  or public.is_admin()
  or (owner = auth.uid() and kind in ('order','transaction','notification')));
create policy docs_insert on public.docs for insert with check (
  public.is_admin()
  or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification')));
create policy docs_update on public.docs for update
  using (public.is_admin() or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification')))
  with check (public.is_admin() or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification')));

-- Xong. Quay lại web: Authentication → Providers → Email → TẮT "Confirm email".
