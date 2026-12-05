// Supabase Edge Function: payment-webhook
// Nhận thông báo "tiền vào tài khoản" từ SePay hoặc Casso và tự xác nhận đơn hàng.
// Cài đặt: xem HUONG_DAN_TU_DONG_THANH_TOAN.md
import { createClient } from "jsr:@supabase/supabase-js@2";

const ORDER_RE = /HUY[A-Z0-9]{6}/g;

/* Tìm mã đơn trong nội dung chuyển khoản (ngân hàng có thể bỏ dấu cách/ký tự lạ) */
export function findCodes(...parts: any[]): string[] {
  const text = parts.filter(Boolean).join(" ").toUpperCase();
  const found = new Set<string>();
  for (const variant of [text, text.replace(/[^A-Z0-9]/g, "")]) {
    for (const m of variant.matchAll(/(?=(HUY[A-Z0-9]{6}))/g)) found.add(m[1]);
  }
  return [...found];
}

/* Áp dụng một khoản tiền vào đơn. Trả về dữ liệu mới hoặc lý do bỏ qua. */
export function settle(order: any, tx: any, amount: number, ref: string, now: number, source: string): any {
  if (!order || order.status === "cancelled") return {skip: "Đơn không tồn tại hoặc đã hủy"};
  if (order.paymentStatus === "paid") return {skip: "Đơn đã thanh toán trước đó"};
  const remaining = Number(order.total) - Number(order.paidAmount || 0);
  if (!(amount > 0)) return {skip: "Số tiền không hợp lệ"};
  if (amount < remaining) return {skip: `Chuyển thiếu: nhận ${amount}đ, cần ${remaining}đ`};
  const note = `Tự động xác nhận qua ${source} (mã GD ${ref})` + (amount > remaining ? `, khách chuyển dư ${amount - remaining}đ` : "");
  const next = {...order};
  const history = [...(order.statusHistory || [])];
  if (order.status === "awaiting_payment") history.push({status: "awaiting_confirm", changedBy: source, changedAt: now, note: "Nhận được tiền chuyển khoản"});
  history.push({status: "processing", changedBy: source, changedAt: now, note});
  Object.assign(next, {
    paidAmount: Number(order.total), paymentStatus: "paid", paymentConfirmed: true, paidAt: now, paidBy: source,
    paymentRejectReason: "", transactionNote: note, status: "processing", statusHistory: history,
  });
  const newTx = tx ? {...tx, status: "confirmed", amount: remaining, by: source, confirmedAt: now, note} : null;
  const notification = {
    id: "ZB" + ref.slice(-8).replace(/[^A-Za-z0-9]/g, ""), owner: order.userId, title: `Đơn #${order.code}`,
    message: `Đơn #${order.code} đã được xác nhận thanh toán.`, orderCode: order.code, read: false, at: now,
  };
  return {order: next, tx: newTx, notification, note};
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") return new Response("OK", {status: 200});
  const key = Deno.env.get("WEBHOOK_KEY") || "";
  const auth = req.headers.get("authorization") || "";
  const okAuth = key && (auth === `Apikey ${key}` || auth === `Bearer ${key}` || req.headers.get("secure-token") === key);
  if (!okAuth) return new Response(JSON.stringify({success: false, message: "Unauthorized"}), {status: 401});

  const body = await req.json().catch(() => ({}));
  const rec = Array.isArray(body?.data) ? body.data : [body];   // Casso gửi {data:[...]}, SePay gửi 1 đối tượng
  const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
  const source = body?.gateway ? "SePay" : Array.isArray(body?.data) ? "Casso" : "Ngân hàng";
  const results: string[] = [];

  for (const t of rec) {
    const incoming = t.transferType ? t.transferType === "in" : Number(t.amount ?? t.transferAmount) > 0;
    if (!incoming) continue;
    const amount = Number(t.transferAmount ?? t.amount);
    const ref = String(t.id ?? t.referenceCode ?? t.tid ?? t.reference ?? Date.now());
    const hookId = `${source}-${ref}`;
    // Chống xử lý trùng: mỗi giao dịch ngân hàng chỉ được ghi một lần
    const ins = await db.from("docs").insert({kind: "bankhook", id: hookId, data: {amount, content: t.content ?? t.description, at: Date.now()}});
    if (ins.error) { results.push(`${hookId}: đã xử lý`); continue; }

    const codes = findCodes(t.code, t.content, t.description);
    let done = false, why = "Không tìm thấy mã đơn trong nội dung";
    for (const code of codes) {
      const {data: row} = await db.from("docs").select("*").eq("kind", "order").eq("id", code).maybeSingle();
      if (!row) continue;
      const {data: txs} = await db.from("docs").select("*").eq("kind", "transaction").filter("data->>orderCode", "eq", code);
      const open = (txs || []).find((x: any) => x.data.type === "payment" && ["pending", "reported"].includes(x.data.status));
      const r = settle(row.data, open?.data || null, amount, ref, Date.now(), source);
      if (r.skip) { why = `#${code}: ${r.skip}`; continue; }
      await db.from("docs").update({data: r.order}).eq("kind", "order").eq("id", code);
      if (open) await db.from("docs").update({data: r.tx}).eq("kind", "transaction").eq("id", open.id);
      if (isUuid(r.notification.owner)) await db.from("docs").upsert({kind: "notification", id: r.notification.id, owner: r.notification.owner, data: r.notification});
      await db.from("docs").upsert({kind: "log", id: "ZL" + ref.slice(-8).replace(/[^A-Za-z0-9]/g, ""), data: {id: "ZL" + ref.slice(-8).replace(/[^A-Za-z0-9]/g, ""), at: Date.now(), admin: `Hệ thống (${source})`, action: "Tự động xác nhận thanh toán", target: `#${code}`, details: `${amount}đ`, userId: row.owner}});
      done = true; results.push(`#${code}: đã xác nhận`); break;
    }
    if (!done) {
      const id = "ZU" + ref.slice(-8).replace(/[^A-Za-z0-9]/g, "");
      await db.from("docs").upsert({kind: "log", id, data: {id, at: Date.now(), admin: `Hệ thống (${source})`, action: "Tiền vào chưa khớp đơn", target: String(t.content ?? t.description ?? ""), details: `${amount}đ — ${why}`, userId: null}});
      results.push(why);
    }
  }
  return new Response(JSON.stringify({success: true, results}), {headers: {"Content-Type": "application/json"}});
});

function isUuid(v: unknown) { return /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(String(v)); }
