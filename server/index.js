// ניהול עבודות – שרת. כניסה עם Google, נתונים נפרדים לכל משתמש, קבצים ב-KV.
// The app page lives in the GitHub repo (app.html), so pushing a new version there updates the site.
const APP_URL = "https://raw.githubusercontent.com/s0586002009-create/nihul-avodot/main/app.html";
let APP = "", appAt = 0;
async function appHtml(env) {
  if (APP && Date.now() - appAt < 3e5) return APP;
  try {
    const r = await fetch(env.APP_URL || APP_URL, { cf: { cacheTtl: 300 } });
    const t = r.ok ? await r.text() : "";
    if (t.includes("nihul-api")) { APP = t; appAt = Date.now(); await env.FILES.put("__app", t); return APP }
  } catch {}
  return APP || await env.FILES.get("__app") || "";
}
const MAXFILE = 10 * 1024 * 1024, MAXTOTAL = 950 * 1024 * 1024, MAXJSON = 1900000, DAY = 864e5;
const SAFE = ["application/pdf", "image/png", "image/jpeg", "image/webp", "image/gif"];
class Fail extends Error { constructor(s, m) { super(m); this.s = s } }
const fail = (s, m) => { throw new Fail(s, m) };
const te = new TextEncoder(), td = new TextDecoder();
const b64u = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=")), c => c.charCodeAt(0));
const rnd = n => b64u(crypto.getRandomValues(new Uint8Array(n)));
const json = (o, s = 200, h = {}) => new Response(JSON.stringify(o), { status: s, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...h } });
const SEC = { "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY" };
async function hmac(env, s) {
  if (!env.SESSION_KEY) fail(500, "האתר עוד לא הוגדר עד הסוף.");
  const k = await crypto.subtle.importKey("raw", te.encode(env.SESSION_KEY), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return b64u(await crypto.subtle.sign("HMAC", k, te.encode(s)));
}
const eq = (a, b) => { if (a.length !== b.length) return false; let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i); return x === 0 };
const cookie = (req, n) => { const m = (req.headers.get("cookie") || "").match(new RegExp("(?:^|;\\s*)" + n + "=([^;]+)")); return m ? m[1] : "" };
const owner = env => String(env.OWNER_EMAIL || "").toLowerCase();

/* ---------- Google ---------- */
let certs = [], certsUntil = 0;
async function verifyGoogle(env, token, nonce) {
  const no = () => fail(401, "הכניסה עם Google לא הושלמה. נסו שוב.");
  const p = String(token).split("."); if (p.length !== 3 || token.length > 6000) no();
  let hd, c; try { hd = JSON.parse(td.decode(unb64u(p[0]))); c = JSON.parse(td.decode(unb64u(p[1]))) } catch { no() }
  if (hd.alg !== "RS256") no();
  let k = certs.find(x => x.kid === hd.kid);
  if (!k || Date.now() > certsUntil) { try { certs = (await (await fetch(env.GOOGLE_CERTS_URL || "https://www.googleapis.com/oauth2/v3/certs")).json()).keys } catch { fail(503, "אין כרגע קשר עם Google. נסו שוב בעוד רגע.") } certsUntil = Date.now() + 36e5; k = certs.find(x => x.kid === hd.kid) }
  if (!k) no();
  const key = await crypto.subtle.importKey("jwk", { kty: "RSA", n: k.n, e: k.e }, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, unb64u(p[2]), te.encode(p[0] + "." + p[1]))) no();
  const now = Date.now() / 1000;
  if (c.aud !== env.GOOGLE_CLIENT_ID || !["https://accounts.google.com", "accounts.google.com"].includes(c.iss) || !(c.exp > now) || !(c.iat < now + 300) || c.nonce !== nonce || c.email_verified !== true || !c.email) no();
  return { email: String(c.email).toLowerCase(), name: String(c.name || c.email).slice(0, 60) };
}

/* ---------- session ---------- */
async function session(req, env) {
  const v = cookie(req, "s"); if (!v) return null;
  const [body, sig] = v.split("."); if (!body || !sig || !eq(sig, await hmac(env, "s:" + body))) return null;
  let o; try { o = JSON.parse(td.decode(unb64u(body))) } catch { return null }
  if (!(o.x > Date.now())) return null;
  const u = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(o.e).first();
  if (!u) return null;
  if (u.seen < Date.now() - 36e5) await env.DB.prepare("UPDATE users SET seen=? WHERE email=?").bind(Date.now(), u.email).run();
  return u;
}
async function setSession(env, email) {
  const body = b64u(te.encode(JSON.stringify({ e: email, x: Date.now() + 30 * DAY })));
  return `s=${body}.${await hmac(env, "s:" + body)}; Path=/; Max-Age=${30 * 86400}; HttpOnly; Secure; SameSite=Lax`;
}
const setting = async (env, k, d = "") => (await env.DB.prepare("SELECT v FROM settings WHERE k=?").bind(k).first())?.v ?? d;
const isAdmin = (env, u) => u && (u.role === "admin" || u.email === owner(env));
async function body(req, max = 4e6) {
  const t = await req.text(); if (t.length > max) fail(413, "הבקשה גדולה מדי.");
  try { return JSON.parse(t || "{}") } catch { fail(400, "בקשה לא תקינה.") }
}

/* ---------- API ---------- */
async function api(req, env, url) {
  const p = url.pathname.slice(5), m = req.method;
  if (m !== "GET" && req.headers.get("x-req") !== "1") fail(403, "בקשה לא מורשית.");
  if (p === "google" && m === "GET") {
    if (!env.GOOGLE_CLIENT_ID) fail(503, "הכניסה עם Google עוד לא הוגדרה.");
    const n = rnd(24), u = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    u.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, response_type: "id_token", scope: "openid email profile", redirect_uri: url.origin + "/", nonce: await hmac(env, "gn:" + n), prompt: "select_account" });
    return json({ url: u.href }, 200, { "set-cookie": `gn=${n}; Path=/api; Max-Age=600; HttpOnly; Secure; SameSite=Lax` });
  }
  if (p === "login" && m === "POST") {
    const n = cookie(req, "gn"); if (!n) fail(401, "פג הזמן לכניסה. נסו שוב.");
    const g = await verifyGoogle(env, String((await body(req, 8000)).token || ""), await hmac(env, "gn:" + n));
    let u = await env.DB.prepare("SELECT * FROM users WHERE email=?").bind(g.email).first();
    if (!u) {
      const own = g.email === owner(env), open = await setting(env, "open") === "1";
      await env.DB.prepare("INSERT INTO users (email,name,status,role,created,seen) VALUES (?,?,?,?,?,?)").bind(g.email, g.name, own || open ? "active" : "pending", own ? "admin" : "user", Date.now(), Date.now()).run();
    } else if (u.name !== g.name) await env.DB.prepare("UPDATE users SET name=? WHERE email=?").bind(g.name, g.email).run();
    const h = new Headers({ "content-type": "application/json", "cache-control": "no-store" });
    h.append("set-cookie", await setSession(env, g.email)); h.append("set-cookie", "gn=; Path=/api; Max-Age=0; HttpOnly; Secure; SameSite=Lax");
    return new Response('{"ok":true}', { headers: h });
  }
  if (p === "logout" && m === "POST") return json({ ok: true }, 200, { "set-cookie": "s=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax" });
  const u = await session(req, env);
  if (p === "me") return json(u ? { email: u.email, name: u.name, status: u.email === owner(env) ? "active" : u.status, admin: isAdmin(env, u) } : { email: null });
  if (!u) fail(401, "צריך להיכנס מחדש.");
  if (u.status !== "active" && u.email !== owner(env)) fail(403, u.status === "blocked" ? "הגישה לחשבון הזה נחסמה." : "החשבון ממתין לאישור המנהל.");
  const E = u.email;
  if (p === "load" && m === "GET") { const d = await env.DB.prepare("SELECT json,rev FROM data WHERE email=?").bind(E).first(); return json({ data: d ? d.json : null, rev: d ? d.rev : 0, email: E, name: u.name, admin: isAdmin(env, u) }) }
  if (p === "rev" && m === "GET") { const d = await env.DB.prepare("SELECT rev FROM data WHERE email=?").bind(E).first(); return json(d ? d.rev : 0) }
  if (p === "save" && m === "POST") {
    const b = await body(req, MAXJSON + 1000), s = String(b.json || "");
    if (s.length > MAXJSON) fail(413, "הנתונים גדולים מדי לשמירה.");
    try { const o = JSON.parse(s); if (!o || !Array.isArray(o.jobs)) throw 0 } catch { fail(400, "נתונים לא תקינים.") }
    const d = await env.DB.prepare("SELECT rev FROM data WHERE email=?").bind(E).first(), cur = d ? d.rev : 0;
    if (!b.force && b.base !== cur) return json({ conflict: true, rev: cur });
    const r = await env.DB.prepare(d ? "UPDATE data SET json=?, rev=?, updated=? WHERE email=? AND rev=?" : "INSERT INTO data (json,rev,updated,email) VALUES (?,?,?,?)").bind(...(d ? [s, cur + 1, Date.now(), E, cur] : [s, 1, Date.now(), E])).run();
    if (d && !r.meta.changes) return json({ conflict: true, rev: (await env.DB.prepare("SELECT rev FROM data WHERE email=?").bind(E).first()).rev });
    return json({ rev: cur + 1 });
  }
  if (p === "file" && m === "POST") {
    const len = +req.headers.get("content-length") || 0; if (len > MAXFILE) fail(413, "הקובץ גדול מ-10MB.");
    const mime = String(req.headers.get("x-type") || ""), name = decodeURIComponent(req.headers.get("x-name") || "file").slice(0, 200);
    if (!SAFE.includes(mime)) fail(415, "אפשר להעלות רק PDF או תמונה.");
    const buf = await req.arrayBuffer(); if (buf.byteLength > MAXFILE || !buf.byteLength) fail(413, "הקובץ ריק או גדול מ-10MB.");
    const tot = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files").first()).t;
    if (tot + buf.byteLength > MAXTOTAL) fail(507, "נגמר המקום לקבצים באתר. צריך לפנות למנהל.");
    const id = rnd(18);
    await env.FILES.put(id, buf);
    await env.DB.prepare("INSERT INTO files (id,email,name,mime,size,created) VALUES (?,?,?,?,?,?)").bind(id, E, name, mime, buf.byteLength, Date.now()).run();
    return json({ id });
  }
  if (p.startsWith("file/") && m === "GET") {
    const id = p.slice(5), f = await env.DB.prepare("SELECT * FROM files WHERE id=? AND email=?").bind(id, E).first();
    if (!f) fail(404, "הקובץ לא נמצא.");
    const b = await env.FILES.get(id, "arrayBuffer"); if (!b) fail(404, "הקובץ לא נמצא.");
    const safe = SAFE.includes(f.mime);
    return new Response(b, { headers: { ...SEC, "content-type": safe ? f.mime : "application/octet-stream", "content-disposition": `${safe && !url.searchParams.has("dl") ? "inline" : "attachment"}; filename*=UTF-8''${encodeURIComponent(f.name)}`, ...(f.mime === "application/pdf" ? {} : { "content-security-policy": "sandbox; default-src 'none'; img-src 'self'; style-src 'unsafe-inline'" }), "cache-control": "private, max-age=3600", "x-frame-options": "SAMEORIGIN" } });
  }
  if (p === "trash" && m === "POST") {
    const ids = ((await body(req)).ids || []).slice(0, 500).map(String);
    for (const id of ids) { const f = await env.DB.prepare("SELECT id FROM files WHERE id=? AND email=?").bind(id, E).first(); if (f) { await env.FILES.delete(id); await env.DB.prepare("DELETE FROM files WHERE id=?").bind(id).run() } }
    return json({ ok: true });
  }
  if (p === "read" && m === "POST") {
    if (!env.AI) fail(503, "קריאת מסמכים לא זמינה כרגע.");
    const type = String(req.headers.get("x-type") || "");
    if (!SAFE.includes(type)) fail(415, "אפשר לקרוא רק PDF או תמונה.");
    const buf = await req.arrayBuffer();
    if (!buf.byteLength || buf.byteLength > 6 * 1024 * 1024) fail(413, "הקובץ גדול מדי לקריאה. אפשר לצלם שוב באיכות נמוכה יותר.");
    const day = new Date().toISOString().slice(0, 10), rk = "rl:" + E + ":" + day;
    const used = +(await env.FILES.get(rk) || 0);
    if (used >= READS_PER_DAY) fail(429, "הגעת למכסת הקריאות להיום. אפשר להמשיך מחר, או למלא ידנית.");
    await env.FILES.put(rk, String(used + 1), { expirationTtl: 2 * 86400 });
    return json(await readDoc(env, buf, type, String(req.headers.get("x-biz") ? decodeURIComponent(req.headers.get("x-biz")) : "").slice(0, 80)));
  }
  if (p === "usage" && m === "GET") {
    const mine = await env.DB.prepare("SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM files WHERE email=?").bind(E).first(), tot = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files").first()).t;
    return json({ files: mine.n, bytes: mine.s, total: tot, max: MAXTOTAL });
  }
  /* admin */
  if (p.startsWith("admin/")) {
    if (!isAdmin(env, u)) fail(403, "רק מנהל יכול לעשות את זה.");
    const q = p.slice(6);
    if (q === "users" && m === "GET") {
      const r = await env.DB.prepare("SELECT u.email,u.name,u.status,u.role,u.created,u.seen,(SELECT COUNT(*) FROM files f WHERE f.email=u.email) files,(SELECT COALESCE(SUM(size),0) FROM files f WHERE f.email=u.email) bytes FROM users u ORDER BY u.status='pending' DESC, u.created DESC").all();
      const tot = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files").first()).t;
      return json({ users: r.results, owner: owner(env), open: await setting(env, "open") === "1", total: tot, max: MAXTOTAL });
    }
    if (q === "user" && m === "POST") {
      const b = await body(req), em = String(b.email || "").toLowerCase();
      if (em === owner(env)) fail(400, "אי אפשר לשנות את המנהל הראשי.");
      if (b.add) { if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) fail(400, "כתובת מייל לא תקינה."); await env.DB.prepare("INSERT OR IGNORE INTO users (email,name,status,role,created) VALUES (?,?,?,?,?)").bind(em, "", "active", "user", Date.now()).run() }
      if (b.status) { if (!["active", "pending", "blocked"].includes(b.status)) fail(400, "מצב לא תקין."); await env.DB.prepare("UPDATE users SET status=? WHERE email=?").bind(b.status, em).run() }
      if (b.role) { if (!["user", "admin"].includes(b.role)) fail(400, "תפקיד לא תקין."); await env.DB.prepare("UPDATE users SET role=? WHERE email=?").bind(b.role, em).run() }
      if (b.remove) {
        const fs = await env.DB.prepare("SELECT id FROM files WHERE email=?").bind(em).all();
        for (const f of fs.results) await env.FILES.delete(f.id);
        await env.DB.batch([env.DB.prepare("DELETE FROM files WHERE email=?").bind(em), env.DB.prepare("DELETE FROM data WHERE email=?").bind(em), env.DB.prepare("DELETE FROM users WHERE email=?").bind(em)]);
      }
      return json({ ok: true });
    }
    if (q === "settings" && m === "POST") { const b = await body(req); await env.DB.prepare("INSERT INTO settings (k,v) VALUES ('open',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(b.open ? "1" : "0").run(); return json({ ok: true }) }
  }
  fail(404, "לא נמצא.");
}


const READS_PER_DAY = 60;
const OCR_MODEL = "@cf/meta/llama-4-scout-17b-16e-instruct", OCR_BACKUP = "@cf/mistralai/mistral-small-3.1-24b-instruct";
const TXT_MODELS = ["@cf/meta/llama-3.3-70b-instruct-fp8-fast", "@cf/meta/llama-4-scout-17b-16e-instruct"];
const OCR_PROMPT = "Transcribe ALL the text in this image exactly as written, line by line, keeping Hebrew text in its original Hebrew letters and numbers exactly as printed. For tables, write each row on one line with cells separated by ' | '. Output only the transcription.";
const READ_PROMPT = (biz, t) => `Below is text transcribed from an Israeli business document (receipt, invoice, transaction invoice, check or work order). Table columns may be misaligned.
${biz ? `The user's own business is "${biz}". ` : ""}The client is the OTHER party: the name after "התקבל מאת", "לכבוד", "עבור", "לקוח" or "שם הלקוח". If the user's business does not appear in the text, the client is the business that issued the document.
Return ONLY one JSON object:
{"kind": "receipt"|"invoice"|"order"|"check"|"other",
 "client": client name copied exactly from the text,
 "num": the document number written after "מס'" in the title (for example after "קבלה מס'"), copied exactly,
 "date": the document date copied exactly as written (Israeli dates are DD/MM/YYYY),
 "total": the final total amount (the largest amount, normally next to "סה\\"כ"), copied as written, never add amounts together,
 "desc": what the money was paid for, taken from the item lines, in Hebrew, up to 8 words,
 "method": payment method if written}
Use null for anything not written.

TEXT:
${t}`;
const amt = v => { const n = parseFloat(String(v ?? "").replace(/[^\d.\-]/g, "")); return isFinite(n) && n > 0 && n < 1e8 ? Math.round(n * 100) / 100 : null };
function pdate(v) {
  v = String(v ?? "").trim(); let m;
  if ((m = v.match(/^(\d{4})-(\d{1,2})-(\d{1,2})/))) return iso(+m[1], +m[2], +m[3]);
  if ((m = v.match(/(\d{1,2})[\/.\-](\d{1,2})[\/.\-](\d{2,4})/))) { let y = +m[3]; if (y < 100) y += 2000; return iso(y, +m[2], +m[1]) }
  return "";
}
function iso(y, mo, d) { if (y < 2000 || y > 2100 || mo < 1 || mo > 12 || d < 1 || d > 31) return ""; const dt = new Date(Date.UTC(y, mo - 1, d)); return dt.getUTCDate() === d ? dt.toISOString().slice(0, 10) : "" }
function parseRead(r, text) {
  let o = r;
  if (typeof o !== "object" || !o) { const m = String(o ?? "").match(/\{[\s\S]*\}/); if (!m) return null; try { o = JSON.parse(m[0]) } catch { try { o = JSON.parse(m[0].replace(/,\s*}/g, "}")) } catch { return null } } }
  const s = (v, n) => v == null || v === "null" ? "" : String(v).trim().slice(0, n);
  let total = amt(o.total);
  // The total must really appear in the document text; otherwise leave it empty rather than guess.
  if (total != null && text) { const nums = (text.match(/\d[\d,]*(?:\.\d+)?/g) || []).map(amt).filter(x => x != null); if (!nums.some(x => Math.abs(x - total) < 0.01)) total = null }
  return { kind: s(o.kind, 10), client: s(o.client, 80), num: s(o.num, 30).replace(/^[^\w\d]+/, "").replace(/^\d{9}$/, x => /עוסק|ח\.?פ|ח"פ/.test(text || "") ? "" : x), date: pdate(o.date), total, desc: s(o.desc, 120), method: s(o.method, 40) };
}
async function aiText(env, md, msgs, max) { const r = await env.AI.run(md, { messages: msgs, max_tokens: max }); return r.response ?? r.choices?.[0]?.message?.content ?? "" }
async function readDoc(env, buf, type, biz) {
  let text = "";
  if (type === "application/pdf") {
    try {
      const r = await env.AI.toMarkdown([{ name: "doc.pdf", blob: new Blob([buf], { type }) }]);
      text = String((Array.isArray(r) ? r[0] : r)?.data || "");
    } catch (e) { console.error(e) }
    if (text.replace(/\s/g, "").length < 15) fail(422, "לא הצלחתי לקרוא טקסט מה-PDF. אפשר לצלם את המסמך ולהעלות תמונה.");
  } else {
    const b = new Uint8Array(buf); let bs = "";
    for (let i = 0; i < b.length; i += 8192) bs += String.fromCharCode(...b.subarray(i, i + 8192));
    const msgs = [{ role: "user", content: [{ type: "text", text: OCR_PROMPT }, { type: "image_url", image_url: { url: `data:${type};base64,` + btoa(bs) } }] }];
    for (const md of [OCR_MODEL, OCR_BACKUP]) { try { text = String(await aiText(env, md, msgs, 1500)); if (text.replace(/\s/g, "").length >= 15) break } catch (e) { console.error(e) } }
    if (text.replace(/\s/g, "").length < 15) fail(422, "לא הצלחתי לקרוא טקסט מהתמונה. כדאי לצלם שוב, קרוב יותר ובאור טוב.");
  }
  text = text.slice(0, 12000);
  for (const md of TXT_MODELS) {
    try { const o = parseRead(await aiText(env, md, [{ role: "user", content: READ_PROMPT(biz, text) }], 400), text); if (o) return o } catch (e) { console.error(e) }
  }
  fail(502, "לא הצלחתי לקרוא את המסמך הפעם. אפשר לנסות שוב או למלא ידנית.");
}

// Static images (icons, screenshots) live in the repo's public/ folder.
const PUB_URL = "https://raw.githubusercontent.com/s0586002009-create/nihul-avodot/main/public/";
const PUB_TYPES = { woff2: "font/woff2", png: "image/png", webp: "image/webp", svg: "image/svg+xml", jpg: "image/jpeg" };
async function pub(name) {
  const ext = name.split(".").pop();
  const r = await fetch(PUB_URL + name, { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!r.ok) return new Response("לא נמצא", { status: 404 });
  return new Response(r.body, { headers: { ...SEC, "content-type": PUB_TYPES[ext], "cache-control": "public, max-age=86400", ...(ext === "svg" ? { "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'" } : {}) } });
}
const MANIFEST = JSON.stringify({ name: "ניהול עבודות", short_name: "ניהול עבודות", lang: "he", dir: "rtl", start_url: "/", scope: "/", display: "standalone", background_color: "#0e3b37", theme_color: "#0e3b37",
  icons: [{ src: "/a/icon-192.png", sizes: "192x192", type: "image/png" }, { src: "/a/icon-512.png", sizes: "512x512", type: "image/png" }, { src: "/a/icon-maskable.png", sizes: "512x512", type: "image/png", purpose: "maskable" }] });
const SW = "self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));self.addEventListener('fetch',e=>{if(e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>new Response('<!doctype html><meta charset=utf-8><meta name=viewport content=\"width=device-width\"><body dir=rtl style=\"font-family:Arial;text-align:center;padding:60px\"><h1>אין חיבור לאינטרנט</h1><p>המערכת שומרת הכול באתר, ולכן צריך חיבור. נסו שוב כשהחיבור יחזור.</p>',{headers:{'content-type':'text/html; charset=utf-8'}})))});";

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname.startsWith("/api/")) return await api(req, env, url);
      if (url.pathname === "/" || url.pathname === "/index.html") {
        const page = await appHtml(env); if (!page) return new Response("<!doctype html><meta charset=utf-8><body dir=rtl style=\"font-family:Arial;text-align:center;padding:60px\"><h1>האתר בהקמה</h1><p>נסו שוב בעוד כמה דקות.</p>", { status: 503, headers: { "content-type": "text/html; charset=utf-8" } });
        return new Response(page, { headers: { ...SEC, "content-type": "text/html; charset=utf-8", "cache-control": "no-cache", "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self' blob:; object-src 'self' blob:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" } });
      }
      if (url.pathname === "/manifest.webmanifest") return new Response(MANIFEST, { headers: { "content-type": "application/manifest+json; charset=utf-8", "cache-control": "public, max-age=3600" } });
      if (url.pathname === "/sw.js") return new Response(SW, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" } });
      if (/^\/a\/[a-z0-9-]+\.(png|webp|svg|jpg|woff2)$/.test(url.pathname)) return await pub(url.pathname.slice(3));
      if (url.pathname === "/privacy") return new Response('<!doctype html><html lang=he dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>מדיניות פרטיות – ניהול עבודות</title><body style="font-family:Arial,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.7;color:#222"><h1>מדיניות פרטיות – ניהול עבודות</h1><p>האתר משמש לניהול עבודות, משימות וקבלות אישיות.</p><h2>מה נשמר</h2><p>בכניסה עם Google נשמרים רק כתובת המייל והשם שלך, כדי לזהות אותך. הנתונים שאתה מזין (עבודות, משימות, הגדרות וקבצים שאתה מעלה) נשמרים בשרת האתר, בחשבון נפרד שרק אתה יכול לראות.</p><h2>מה לא עושים</h2><p>האתר אינו ניגש לדרייב, למייל או ליומן שלך, אינו מוכר מידע ואינו מעביר אותו לאף גורם. אין פרסומות ואין מעקב.</p><h2>מחיקה</h2><p>אפשר למחוק כל נתון מתוך המערכת, ולבקש ממנהל האתר למחוק את החשבון כולו.</p></body></html>', { headers: { ...SEC, "content-type": "text/html; charset=utf-8" } });
      if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
      return new Response("לא נמצא", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
    } catch (e) {
      if (e instanceof Fail) return json({ error: e.message }, e.s);
      console.error(e); return json({ error: "משהו השתבש. נסו שוב." }, 500);
    }
  }
};
