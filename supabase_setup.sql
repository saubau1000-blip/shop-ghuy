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

-- 6a) Đếm tồn kho đã bán qua web (chỉ đơn do khách đặt, chưa hủy, sau lần Admin cập nhật tồn gần nhất)
create or replace function public.stock_reserved(pid text, since numeric) returns numeric
language sql stable security definer set search_path = public as $$
  select coalesce(sum(coalesce((i->>'quantity')::numeric, 0)), 0)
  from public.docs o, jsonb_array_elements(case when jsonb_typeof(o.data->'items') = 'array' then o.data->'items' else '[]'::jsonb end) i
  where o.kind = 'order' and not o.deleted and coalesce(o.data->>'status', '') <> 'cancelled'
    and coalesce(o.data->>'source', 'web') = 'web' and i->>'productId' = pid
    and coalesce(nullif(o.data->>'createdAt', '')::numeric, 0) > since;
$$;
-- Tồn còn lại cho từng sản phẩm có giới hạn (công khai, chỉ trả về số)
create or replace function public.stock_left() returns jsonb
language sql stable security definer set search_path = public as $$
  select coalesce(jsonb_object_agg(p.id, greatest(0, (p.data->>'stock')::numeric
         - public.stock_reserved(p.id, coalesce(nullif(p.data->>'stockAt', '')::numeric, 0)))), '{}'::jsonb)
  from public.docs p where p.kind = 'product' and not p.deleted and nullif(p.data->>'stock', '') is not null;
$$;
grant execute on function public.stock_left() to anon, authenticated;

-- 6) Chặn khách tự sửa đơn/tiền
create or replace function public.guard_docs() returns trigger
language plpgsql security definer set search_path = public as $$
declare existed boolean; old_row public.docs; item jsonb; prod jsonb; cdata jsonb; unit numeric; qty numeric; sub numeric := 0; disc numeric; maxd numeric; refuser uuid; refpct numeric;
begin
  new.updated_at := clock_timestamp();
  if auth.uid() is null or public.is_admin() then return new; end if;
  if new.kind not in ('order','transaction','notification','message','review') then raise exception 'Bạn không có quyền sửa dữ liệu này.'; end if;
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
      -- Kiểm tra giá trên máy chủ (bỏ qua nếu Admin chưa từng đẩy sản phẩm lên)
      if exists (select 1 from public.docs where kind = 'product' and not deleted) then
        if jsonb_typeof(new.data->'items') <> 'array' or jsonb_array_length(new.data->'items') = 0 then
          raise exception 'Đơn hàng không có sản phẩm.';
        end if;
        for item in select * from jsonb_array_elements(new.data->'items') loop
          select data into prod from public.docs where kind = 'product' and id = item->>'productId' and not deleted;
          if prod is null or coalesce((prod->>'deleted')::boolean, false) or not coalesce((prod->>'active')::boolean, true) then
            raise exception 'Có sản phẩm không còn bán.';
          end if;
          unit := coalesce((prod->>'salePrice')::numeric, (prod->>'price')::numeric);
          qty := (item->>'quantity')::numeric;
          if qty is null or qty < 1 or qty > 99 or qty <> trunc(qty) then raise exception 'Số lượng không hợp lệ.'; end if;
          if (item->>'unitPrice')::numeric is distinct from unit or (item->>'subtotal')::numeric is distinct from unit * qty then
            raise exception 'Giá sản phẩm đã thay đổi, hãy tải lại trang rồi đặt lại.';
          end if;
          if nullif(prod->>'stock', '') is not null
             and public.stock_reserved(item->>'productId', coalesce(nullif(prod->>'stockAt', '')::numeric, 0)) + qty > (prod->>'stock')::numeric then
            raise exception '% đã hết hoặc không đủ số lượng.', coalesce(prod->>'name', 'Sản phẩm');
          end if;
          sub := sub + unit * qty;
        end loop;
        disc := coalesce((new.data->>'discount')::numeric, 0);
        if (new.data->>'subtotal')::numeric is distinct from sub then raise exception 'Tổng tiền đơn không khớp.'; end if;
        if disc <> 0 then
          if upper(coalesce(new.data->'coupon'->>'code', '')) like 'REF%' then
            -- Mã giới thiệu: REF + 6 ký tự đầu của mã khách giới thiệu, chỉ dùng cho đơn đầu tiên
            select id into refuser from public.profiles
              where 'REF' || upper(left(replace(id::text, '-', ''), 6)) = upper(new.data->'coupon'->>'code') limit 1;
            if refuser is null or refuser = auth.uid() then raise exception 'Mã giới thiệu không hợp lệ.'; end if;
            if exists (select 1 from public.docs where kind = 'order' and owner = auth.uid() and id <> new.id and not deleted
                       and coalesce(data->>'status', '') <> 'cancelled') then
              raise exception 'Mã giới thiệu chỉ dùng cho đơn hàng đầu tiên.';
            end if;
            select least(50, greatest(1, coalesce(nullif(data->>'referralPercent', '')::numeric, 5))) into refpct
              from public.docs where kind = 'settings' and not deleted limit 1;
            maxd := least(sub, floor(sub * coalesce(refpct, 5) / 100));
          else
            select data into cdata from public.docs where kind = 'coupon' and not deleted
              and upper(data->>'code') = upper(coalesce(new.data->'coupon'->>'code', '')) and coalesce((data->>'active')::boolean, false);
            if cdata is null then raise exception 'Mã giảm giá không hợp lệ.'; end if;
            if nullif(cdata->>'limit', '') is not null and (select count(*) from public.docs where kind = 'order' and not deleted
               and coalesce(data->>'status', '') <> 'cancelled' and upper(data->'coupon'->>'code') = upper(cdata->>'code')) >= (cdata->>'limit')::numeric then
              raise exception 'Mã đã hết lượt sử dụng.';
            end if;
            maxd := least(sub, case when cdata->>'type' = 'percentage' then floor(sub * (cdata->>'value')::numeric / 100) else (cdata->>'value')::numeric end);
          end if;
          if disc < 0 or maxd is null or disc > maxd then raise exception 'Mức giảm giá không hợp lệ.'; end if;
        end if;
        if (new.data->>'total')::numeric is distinct from sub - disc then raise exception 'Tổng tiền đơn không khớp.'; end if;
      end if;
    else
      if new.data->>'total' is distinct from old_row.data->>'total'
         or new.data->>'paidAmount' is distinct from old_row.data->>'paidAmount' then
        raise exception 'Không được sửa số tiền của đơn.';
      end if;
      if new.data->'delivery' is distinct from old_row.data->'delivery' then
        raise exception 'Chỉ Admin được gửi tool cho khách.';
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
  elsif new.kind = 'message' then
    if existed then raise exception 'Không thể sửa tin nhắn đã gửi.'; end if;
    if new.data->>'from' is distinct from 'user' then raise exception 'Chỉ Admin được trả lời với tư cách shop.'; end if;
    if new.data->>'owner' is distinct from auth.uid()::text then raise exception 'Tin nhắn không thuộc tài khoản này.'; end if;
    if length(coalesce(new.data->>'text', '')) > 1000 then raise exception 'Tin nhắn tối đa 1000 ký tự.'; end if;
    if length(coalesce(new.data->>'text', '')) = 0 and new.data->>'image' is null then raise exception 'Tin nhắn trống.'; end if;
    if new.data->>'image' is not null and (length(new.data->>'image') > 450000
       or new.data->>'image' !~ '^data:image/jpeg;base64,[A-Za-z0-9+/=]+$') then
      raise exception 'Ảnh không hợp lệ hoặc quá lớn.';
    end if;
    if new.deleted then raise exception 'Không thể xóa tin nhắn.'; end if;
  elsif new.kind = 'review' then
    if existed then raise exception 'Không thể sửa đánh giá đã gửi.'; end if;
    if new.deleted or new.data->>'owner' is distinct from auth.uid()::text or new.data->>'status' is distinct from 'pending' then
      raise exception 'Đánh giá không hợp lệ.';
    end if;
    if coalesce((new.data->>'rating')::int, 0) not between 1 and 5 or length(coalesce(new.data->>'text', '')) > 600 then
      raise exception 'Đánh giá không hợp lệ (1–5 sao, tối đa 600 ký tự).';
    end if;
    if new.id is distinct from (new.data->>'orderCode') || '-' || (new.data->>'productId') then raise exception 'Đánh giá không hợp lệ.'; end if;
    if not exists (select 1 from public.docs o where o.kind = 'order' and o.id = new.data->>'orderCode' and o.owner = auth.uid()
                   and o.data->>'paymentStatus' = 'paid'
                   and o.data->'items' @> jsonb_build_array(jsonb_build_object('productId', new.data->>'productId'))) then
      raise exception 'Bạn chỉ đánh giá được sản phẩm trong đơn đã thanh toán.';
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
  or (kind = 'review' and data->>'status' = 'approved' and not deleted)
  or public.is_admin()
  or (owner = auth.uid() and kind in ('order','transaction','notification','message','review')));
create policy docs_insert on public.docs for insert with check (
  public.is_admin()
  or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification','message','review')));
create policy docs_update on public.docs for update
  using (public.is_admin() or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification')))
  with check (public.is_admin() or (owner = auth.uid() and public.my_role() = 'user' and kind in ('order','transaction','notification')));


-- Tự giao tool khi đơn đã thanh toán (link/mật khẩu nằm trong doc kind 'secret', chỉ Admin đọc được)
create or replace function public.auto_deliver() returns trigger
language plpgsql security definer set search_path = public as $$
declare it jsonb; sec jsonb; arr jsonb := '[]'::jsonb;
begin
  if new.kind <> 'order' or new.deleted then return new; end if;
  if new.data->>'paymentStatus' is distinct from 'paid' or new.data->'delivery' is not null then return new; end if;
  for it in select * from jsonb_array_elements(coalesce(new.data->'items', '[]'::jsonb)) loop
    select data into sec from public.docs where kind = 'secret' and id = it->>'productId' and not deleted;
    if sec is not null and coalesce(sec->>'link', '') <> '' then
      arr := arr || jsonb_build_array(jsonb_build_object('name', it->>'productName', 'link', sec->>'link',
        'password', coalesce(sec->>'password', ''), 'note', coalesce(sec->>'note', '')));
    end if;
  end loop;
  if jsonb_array_length(arr) > 0 then
    new.data := new.data || jsonb_build_object('delivery', jsonb_build_object('items', arr, 'link', arr->0->>'link',
      'password', arr->0->>'password', 'note', arr->0->>'note',
      'sentAt', (extract(epoch from clock_timestamp()) * 1000)::bigint, 'by', 'Tự động'));
  end if;
  return new;
end $$;
drop trigger if exists zz_auto_deliver_trg on public.docs;
create trigger zz_auto_deliver_trg before insert or update on public.docs
  for each row execute function public.auto_deliver();

-- =====================================================================
-- 7) BÁO ĐƠN MỚI QUA DISCORD / TELEGRAM (không bắt buộc)
-- Có đơn mới là máy chủ tự gửi tin cho bạn. Khóa nằm trong bảng private_config,
-- bảng này khóa kín: khách và Admin trên web KHÔNG đọc được.
-- =====================================================================
create extension if not exists pg_net with schema extensions;
create table if not exists public.private_config (key text primary key, value text not null);
alter table public.private_config enable row level security;   -- không có policy = không ai đọc qua web

create or replace function public.notify_new_order() returns trigger
language plpgsql security definer set search_path = public, extensions as $$
declare tok text; chat text; hook text; msg text; sp text;
begin
  if new.kind <> 'order' or new.deleted then return new; end if;
  begin
    select value into tok from public.private_config where key = 'telegram_token';
    select value into chat from public.private_config where key = 'telegram_chat';
    select value into hook from public.private_config where key = 'discord_webhook';
    if tok is null and hook is null then return new; end if;
    select string_agg((i->>'productName') || ' x' || (i->>'quantity'), ', ') into sp from jsonb_array_elements(new.data->'items') i;
    msg := 'Đơn mới #' || new.id || ' - ' || replace(to_char((new.data->>'total')::numeric, 'FM999,999,999'), ',', '.') || 'đ'
      || E'\nKhách: ' || coalesce(new.data->'customer'->>'name', '') || ' ' || coalesce(new.data->'customer'->>'phone', '') || ' ' || coalesce(new.data->'customer'->>'social', '')
      || E'\nSản phẩm: ' || coalesce(sp, '');
    if tok is not null and chat is not null then
      perform net.http_post(url := 'https://api.telegram.org/bot' || tok || '/sendMessage',
        body := jsonb_build_object('chat_id', chat, 'text', msg), headers := '{"Content-Type":"application/json"}'::jsonb);
    end if;
    if hook is not null then
      perform net.http_post(url := hook, body := jsonb_build_object('content', msg), headers := '{"Content-Type":"application/json"}'::jsonb);
    end if;
  exception when others then null;   -- lỗi báo tin không bao giờ làm hỏng việc đặt đơn
  end;
  return new;
end $$;
drop trigger if exists notify_new_order_trg on public.docs;
create trigger notify_new_order_trg after insert on public.docs
  for each row execute function public.notify_new_order();

-- Báo tin nhắn mới của khách (dùng chung cấu hình Discord/Telegram ở trên)
create or replace function public.notify_new_message() returns trigger
language plpgsql security definer set search_path = public, extensions as $$
declare tok text; chat text; hook text; msg text;
begin
  if new.kind <> 'message' or new.deleted or new.data->>'from' is distinct from 'user' then return new; end if;
  begin
    select value into tok from public.private_config where key = 'telegram_token';
    select value into chat from public.private_config where key = 'telegram_chat';
    select value into hook from public.private_config where key = 'discord_webhook';
    if tok is null and hook is null then return new; end if;
    msg := 'Tin nhắn mới từ ' || coalesce(new.data->>'name', 'khách') || E':\n' || left(coalesce(new.data->>'text', ''), 300);
    if tok is not null and chat is not null then
      perform net.http_post(url := 'https://api.telegram.org/bot' || tok || '/sendMessage',
        body := jsonb_build_object('chat_id', chat, 'text', msg), headers := '{"Content-Type":"application/json"}'::jsonb);
    end if;
    if hook is not null then
      perform net.http_post(url := hook, body := jsonb_build_object('content', msg), headers := '{"Content-Type":"application/json"}'::jsonb);
    end if;
  exception when others then null;
  end;
  return new;
end $$;
drop trigger if exists notify_new_message_trg on public.docs;
create trigger notify_new_message_trg after insert on public.docs
  for each row execute function public.notify_new_message();

-- Muốn bật báo đơn: bỏ dấu -- ở các dòng dưới, thay giá trị thật, rồi Run.
-- Discord: kênh → Chỉnh sửa kênh → Tích hợp → Webhook → Sao chép URL Webhook
-- insert into public.private_config values ('discord_webhook', 'https://discord.com/api/webhooks/...')
--   on conflict (key) do update set value = excluded.value;
-- Telegram: tạo bot với @BotFather lấy token, lấy chat id từ @userinfobot
-- insert into public.private_config values ('telegram_token', '123456:ABC...'), ('telegram_chat', '123456789')
--   on conflict (key) do update set value = excluded.value;

-- Xong. Quay lại web: Authentication → Sign In / Providers → TẮT "Confirm email".

-- 8) Cấp quyền truy cập bảng cho API (bắt buộc với project Supabase mới; RLS vẫn chặn mọi truy cập trái phép)
grant usage on schema public to anon, authenticated;
grant select, insert, update, delete on public.profiles to authenticated;
grant select, insert, update, delete on public.docs to authenticated;
grant select on public.docs to anon;
