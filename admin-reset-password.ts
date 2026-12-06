// Supabase Edge Function: admin-reset-password
// Cho phép Admin/Owner đặt lại mật khẩu cho khách. Chạy trên máy chủ nên khóa service_role
// KHÔNG bao giờ nằm trong trang web. Cài đặt: xem HUONG_DAN_V3.md
import { createClient } from "jsr:@supabase/supabase-js@2";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...CORS, "Content-Type": "application/json" } });

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: CORS });
  if (req.method !== "POST") return json({ message: "Method not allowed" }, 405);
  try {
    const url = Deno.env.get("SUPABASE_URL")!;
    const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
    const admin = createClient(url, serviceKey, { auth: { persistSession: false } });

    // 1) Xác minh người gọi bằng token đăng nhập (không dùng "Verify JWT" vì khóa mới không phải JWT)
    const token = (req.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
    if (!token) return json({ message: "Chưa đăng nhập." }, 401);
    const { data: who, error: e1 } = await admin.auth.getUser(token);
    if (e1 || !who?.user) return json({ message: "Phiên đăng nhập không hợp lệ." }, 401);

    // 2) Người gọi phải là admin/owner đang hoạt động
    const { data: me } = await admin.from("profiles").select("role,status").eq("id", who.user.id).maybeSingle();
    if (!me || me.status !== "active" || !["admin", "owner"].includes(me.role)) return json({ message: "Bạn không có quyền." }, 403);

    // 3) Kiểm tra dữ liệu
    const { userId, password } = await req.json();
    if (typeof userId !== "string" || !/^[0-9a-f-]{36}$/i.test(userId)) return json({ message: "Tài khoản không hợp lệ." }, 400);
    if (typeof password !== "string" || password.length < 8 || password.length > 72) return json({ message: "Mật khẩu từ 8 đến 72 ký tự." }, 400);

    // 4) Admin chỉ được đặt lại cho khách; chỉ Owner được đặt cho admin/owner khác
    const { data: target } = await admin.from("profiles").select("role").eq("id", userId).maybeSingle();
    if (!target) return json({ message: "Không tìm thấy tài khoản." }, 404);
    if (target.role !== "user" && me.role !== "owner" && userId !== who.user.id) return json({ message: "Chỉ Owner được đặt lại mật khẩu của quản trị viên." }, 403);

    const { error } = await admin.auth.admin.updateUserById(userId, { password });
    if (error) return json({ message: error.message }, 400);
    return json({ ok: true });
  } catch (e) {
    return json({ message: String((e as Error)?.message || e) }, 500);
  }
});
