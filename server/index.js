// ניהול עבודות – שרת. כניסה עם Google, נתונים נפרדים לכל משתמש, קבצים ב-KV.
// The app page lives in the GitHub repo (app.html), so pushing a new version there updates the site.
const APP_URL = "https://raw.githubusercontent.com/s0586002009-create/nihul-avodot/main/app.html";
let APP = "", appAt = 0;
async function appHtml(env) {
  if (APP && Date.now() - appAt < 3e5) return APP;
  try {
    const r = await fetch(env.APP_URL || APP_URL, { cf: { cacheTtl: 300 } });
    const t = r.ok ? await r.text() : "";
    if (t.includes("nihul-api")) { const changed = t !== APP; APP = t; appAt = Date.now(); if (changed && await env.FILES.get("__app") !== t) await env.FILES.put("__app", t); return APP }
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
  if (u.seen < Date.now() - 6e4) { await env.DB.prepare("UPDATE users SET seen=? WHERE email=?").bind(Date.now(), u.email).run(); try { await actMark(env, u.email, 0) } catch {} }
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
      await env.DB.prepare("INSERT INTO users (email,name,status,role,created,seen) VALUES (?,?,?,?,?,?)").bind(g.email, g.name, own || open ? "active" : "pending", own ? "admin" : "user", Date.now(), Date.now()).run(); await sput(env, "nw:" + g.email, "1");
    } else if (u.name !== g.name) await env.DB.prepare("UPDATE users SET name=? WHERE email=?").bind(g.name, g.email).run();
    try { await actMark(env, g.email, 0) } catch {}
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
    const qb = (await quota(env, E)).bytes;
    if (qb !== Infinity) { const mine = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files WHERE email=?").bind(E).first()).t; if (mine + buf.byteLength > qb) fail(507, `הגעת למכסת המקום שלך (${Math.round(qb / 1048576)} MB). אפשר למחוק קבלות ישנות, או לבקש מהמנהל עוד מקום.`) }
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
    const used = +(await sget(env, rk) || 0);
    if (used >= (await quota(env, E)).reads) fail(429, "הגעת למכסת הקריאות להיום. אפשר להמשיך מחר, למלא ידנית, או לבקש מהמנהל מכסה גדולה יותר.");
    await sput(env, rk, String(used + 1), 2 * 86400); try { await actMark(env, E, 1) } catch {}
    return json(await readDoc(env, buf, type, String(req.headers.get("x-biz") ? decodeURIComponent(req.headers.get("x-biz")) : "").slice(0, 80)));
  }
  if (p === "push/key" && m === "GET") return json({ key: (await vapidKeys(env)).pub });
  if (p === "push/sub" && m === "POST") {
    const b = await body(req, 5000), sub = b.sub || {};
    if (!PUSH_HOSTS.test(String(sub.endpoint || "")) || String(sub.endpoint).length > 800 || !sub.keys || !/^[\w-]{80,100}$/.test(sub.keys.p256dh || "") || !/^[\w-]{16,30}$/.test(sub.keys.auth || "")) fail(400, "המכשיר הזה לא נתמך להתראות.");
    const subs = (await sget(env, "ps:" + E, true) || []).filter(x => x.endpoint !== sub.endpoint);
    subs.unshift({ endpoint: sub.endpoint, keys: { p256dh: sub.keys.p256dh, auth: sub.keys.auth } });
    await sput(env, "ps:" + E, subs.slice(0, 6));
    return json({ ok: true });
  }
  if (p === "push/unsub" && m === "POST") {
    const b = await body(req, 2000), subs = (await sget(env, "ps:" + E, true) || []).filter(x => x.endpoint !== b.endpoint);
    if (subs.length) await sput(env, "ps:" + E, subs); else await sdel(env, "ps:" + E);
    return json({ ok: true });
  }
  if (p === "push/plan" && m === "POST") {
    const b = await body(req, 30000), pl = b.plan || {}, d = {};
    for (const [k, v] of Object.entries(pl.d || {}).slice(0, 31)) if (/^\d{4}-\d{2}-\d{2}$/.test(k) && v) d[k] = { t: String(v.t || "ניהול עבודות").slice(0, 60), b: String(v.b || "").slice(0, 400), u: "/" };
    const h = Math.max(5, Math.min(22, Math.floor(+pl.h || 7)));
    if (Object.keys(d).length) await sput(env, "pp:" + E, { h, d }); else await sdel(env, "pp:" + E);
    return json({ ok: true });
  }
  if (p === "push/test" && m === "POST") {
    const day = new Date().toISOString().slice(0, 10), rk = "pt:" + E + ":" + day, n = +(await sget(env, rk) || 0);
    if (n >= 10) fail(429, "נשלחו היום מספיק התראות ניסיון.");
    await sput(env, rk, String(n + 1), 2 * 86400);
    return json({ sent: await pushAll(env, E, { t: "ניהול עבודות", b: "ההתראות עובדות. כך תיראה התזכורת של הבוקר.", u: "/", tag: "test" }) });
  }
  if (p === "feedback" && m === "POST") {
    const b = await body(req, 3000000), kind = b.kind === "idea" ? "idea" : "bug", text = String(b.text || "").trim().slice(0, 3000), view = String(b.view || "").replace(/[^a-z]/g, "").slice(0, 20);
    if (text.length < 3) fail(400, "צריך לכתוב כמה מילים.");
    const day = new Date().toISOString().slice(0, 10), rk = "fq:" + E + ":" + day, n = +(await sget(env, rk) || 0);
    if (n >= 5) fail(429, "נשלחו היום מספיק פניות. אפשר לשלוח עוד מחר.");
    await sput(env, rk, String(n + 1), 2 * 86400);
    const u = await env.DB.prepare("SELECT name FROM users WHERE email=?").bind(E).first(), name = (u && u.name) || E, ts = Date.now(), fid = ts + ":" + rnd(4);
    const att = [], keys = [];
    for (const [i, im] of (Array.isArray(b.imgs) ? b.imgs : []).slice(0, 3).entries()) {
      const d = String(im || ""); if (!/^[A-Za-z0-9+/=]+$/.test(d) || d.length > 900000) continue;
      const bin = unb64u(d); if (!(bin[0] === 0xff && bin[1] === 0xd8)) continue;
      const k = "fbi:" + fid + ":" + i; await env.FILES.put(k, bin, { expirationTtl: 400 * 86400 }); keys.push(k);
      att.push({ n: `screenshot-${i + 1}.jpg`, mime: "image/jpeg", b64: d });
    }
    await sput(env, "fb:" + fid, { t: ts, e: E, n: name, k: kind, v: view, x: text, i: keys }, 400 * 86400);
    const title = (kind === "idea" ? "הצעה לשיפור" : "דיווח על בעיה") + " מ" + name;
    const msg = { t: title, att, foot: "הפנייה נשלחה מטופס \"דיווח או הצעה\" באתר. אפשר להשיב ישירות למייל הזה כדי לענות לפונה.", r: E, s: [{ h: "", L: ["מאת: " + name + " (" + E + ")", view ? "מסך: " + view : "", ...text.split(/\n+/).slice(0, 14)].filter(Boolean) }] };
    let sent = false; const own = owner(env);
    try { if (own) sent = await (await sget(env, "gm:" + own) ? mailSend(env, own, msg) : (env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY) ? relaySend(env, own, msg) : false) } catch (e) { console.error(e) }
    try { if (own) await pushAll(env, own, { t: title, b: text.slice(0, 120), u: "/#admin", tag: "fb" }) } catch (e) {}
    return json({ ok: true, sent });
  }
  if (p.startsWith("admin/fbimg/") && m === "GET") {
    if (!isAdmin(env, u)) fail(403, "רק מנהל יכול לעשות את זה.");
    const k = decodeURIComponent(p.slice(12)); if (!/^fbi:[\d:a-zA-Z_-]+$/.test(k)) fail(404, "לא נמצא.");
    const v = await env.FILES.get(k, "arrayBuffer"); if (!v) fail(404, "התמונה כבר לא שמורה.");
    return new Response(v, { headers: { ...SEC, "content-type": "image/jpeg", "cache-control": "private, max-age=86400" } });
  }
  if (p === "admin/feedback" && m === "GET") {
    if (!isAdmin(env, u)) fail(403, "רק מנהל יכול לעשות את זה.");
    const rows = (await (await sdb(env)).prepare("SELECT v FROM kv2 WHERE k LIKE 'fb:%' ORDER BY k DESC LIMIT 100").all()).results || [];
    return json({ items: rows.map(r => { try { return JSON.parse(r.v) } catch { return null } }).filter(Boolean) });
  }
  if (p === "news" && m === "GET") return json({ on: !!(await sget(env, "nw:" + E)) });
  if (p === "news" && m === "POST") { const b = await body(req, 200); if (b.on) await sput(env, "nw:" + E, "1"); else await sdel(env, "nw:" + E); return json({ ok: true }) }
  if (p === "mail" && m === "GET") return json({ ready: !!env.GOOGLE_CLIENT_SECRET, on: !!(await sget(env, "gm:" + E)), relay: !!(env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY), site: !!(await sget(env, "ms:" + E)) });
  if (p === "mail/site" && m === "POST") {
    if (!(env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY)) fail(503, "שליחת מיילים מהאתר עוד לא הופעלה.");
    const b = await body(req, 200);
    if (b.on) await sput(env, "ms:" + E, "1"); else await sdel(env, "ms:" + E);
    return json({ ok: true });
  }
  if (p === "mail/start" && m === "POST") {
    if (!env.GOOGLE_CLIENT_SECRET) fail(503, "שליחת מיילים עוד לא הופעלה באתר.");
    const st = rnd(24); await sput(env, "gs:" + st, E, 900);
    const u = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    u.search = new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, response_type: "code", scope: "openid email https://www.googleapis.com/auth/gmail.send", redirect_uri: url.origin + "/auth/gmail", access_type: "offline", prompt: "consent", login_hint: E, state: st });
    return json({ url: u.href });
  }
  if (p === "mail/plan" && m === "POST") {
    const b = await body(req, 60000), pl = b.plan || {}, d = {}, cl = (v, n) => String(v || "").slice(0, n);
    for (const [k, v] of Object.entries(pl.d || {}).slice(0, 31)) if (/^\d{4}-\d{2}-\d{2}$/.test(k) && v && Array.isArray(v.s)) d[k] = { t: cl(v.t, 90), s: v.s.slice(0, 4).map(x => ({ h: cl(x.h, 60), L: (Array.isArray(x.L) ? x.L : []).slice(0, 14).map(y => cl(y, 220)) })) };
    const h = Math.max(5, Math.min(22, Math.floor(+pl.h || 7)));
    if (Object.keys(d).length) await sput(env, "mp:" + E, { h, d }); else await sdel(env, "mp:" + E);
    return json({ ok: true });
  }
  if (p === "mail/test" && m === "POST") {
    const day = new Date().toISOString().slice(0, 10), rk = "mt:" + E + ":" + day, n = +(await sget(env, rk) || 0);
    if (n >= 5) fail(429, "נשלחו היום מספיק מיילי ניסיון.");
    await sput(env, rk, String(n + 1), 2 * 86400);
    const pl = await sget(env, "mp:" + E, true), first = pl && pl.d && Object.keys(pl.d).sort()[0];
    await mailSend(env, E, first ? { ...pl.d[first], t: "דוגמה: " + pl.d[first].t } : { t: "ניהול עבודות: המיילים עובדים", s: [{ h: "", L: ["כך יגיעו התזכורות שבחרת, מהתיבה שלך אל עצמך."] }] }, true);
    return json({ ok: true });
  }
  if (p === "mail/client" && m === "POST") {
    const b = await body(req, 20000), to = String(b.to || "").trim().toLowerCase(), subj = String(b.subject || "").trim().slice(0, 150), text = String(b.text || "").slice(0, 8000);
    if (!/^[^@\s<>,;]+@[^@\s<>,;]+\.[^@\s<>,;]+$/.test(to)) fail(400, "כתובת המייל של הלקוח לא תקינה.");
    if (!subj || !text.trim()) fail(400, "צריך נושא ותוכן להודעה.");
    if (!(await sget(env, "gm:" + E))) fail(400, "כדי לשלוח ללקוחות צריך קודם לחבר את ה-Gmail שלך בהגדרות.");
    const day = new Date().toISOString().slice(0, 10), rk = "mc:" + E + ":" + day, n = +(await sget(env, rk) || 0);
    if (n >= 40) fail(429, "נשלחו היום 40 מיילים ללקוחות. אפשר להמשיך מחר.");
    const from = (b.from === "biz" && String(b.biz || "").trim() ? String(b.biz).trim() : b.from === "me" && u.name ? u.name : "ניהול עבודות").replace(/[\r\n<>"]/g, "").slice(0, 60);
    const msg = { to, from, t: subj };
    if (b.style === "plain") msg.plain = text; else msg.html = cliHtml(from, subj, text);
    await mailSend(env, E, msg, true); await sput(env, rk, String(n + 1), 2 * 86400);
    return json({ ok: true });
  }
  if (p === "mail/off" && m === "POST") {
    const enc = await sget(env, "gm:" + E);
    if (enc) { try { const rt = await unseal(env, enc); await fetch("https://oauth2.googleapis.com/revoke", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ token: rt }) }) } catch {} }
    await sdel(env, "gm:" + E); if (!(await sget(env, "ms:" + E))) await sdel(env, "mp:" + E);
    return json({ ok: true });
  }
  if (p === "sheet" && m === "GET") return json({ token: await sget(env, "st:" + E) });
  if (p === "sheet/on" && m === "POST") {
    const old = await sget(env, "st:" + E); if (old) await sdel(env, "sk:" + old);
    const t = rnd(24); await sput(env, "st:" + E, t); await sput(env, "sk:" + t, E);
    return json({ token: t });
  }
  if (p === "sheet/off" && m === "POST") { const old = await sget(env, "st:" + E); if (old) await sdel(env, "sk:" + old); await sdel(env, "st:" + E); return json({ ok: true }) }
  if (p === "usage" && m === "GET") {
    const mine = await env.DB.prepare("SELECT COUNT(*) n, COALESCE(SUM(size),0) s FROM files WHERE email=?").bind(E).first(), tot = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files").first()).t;
    const qb = (await quota(env, E)).bytes;
    return json({ files: mine.n, bytes: mine.s, total: tot, max: MAXTOTAL, mine: qb === Infinity ? null : qb });
  }
  /* admin */
  if (p.startsWith("admin/")) {
    if (!isAdmin(env, u)) fail(403, "רק מנהל יכול לעשות את זה.");
    const q = p.slice(6);
    if (q === "users" && m === "GET") {
      const r = await env.DB.prepare("SELECT u.email,u.name,u.status,u.role,u.created,u.seen,(SELECT COUNT(*) FROM files f WHERE f.email=u.email) files,(SELECT COALESCE(SUM(size),0) FROM files f WHERE f.email=u.email) bytes FROM users u ORDER BY u.status='pending' DESC, u.created DESC").all();
      const tot = (await env.DB.prepare("SELECT COALESCE(SUM(size),0) t FROM files").first()).t;
      const qs = {}, day = new Date().toISOString().slice(0, 10), used = {}, act = {};
      for (const x of (await (await sdb(env)).prepare("SELECT k,v FROM kv2 WHERE k LIKE 'q:%' OR k LIKE 'rl:%' OR k LIKE 'ac:%'").all()).results) {
        if (x.k.startsWith("q:")) { try { qs[x.k.slice(2)] = JSON.parse(x.v) } catch {} }
        else if (x.k.startsWith("ac:")) { try { const a = JSON.parse(x.v), l = a.s && a.s[a.s.length - 1], wk = Date.now() - 7 * DAY; act[x.k.slice(3)] = { inAt: l ? l[0] : 0, outAt: l ? l[1] : 0, week: (a.s || []).reduce((t, y) => t + (y[1] > wk ? y[1] - Math.max(y[0], wk) : 0), 0), d: a.d || {} } } catch {} }
        else if (x.k.endsWith(":" + day)) used[x.k.slice(3, -11)] = +x.v;
      }
      for (const x of r.results) { x.q = qs[x.email] || {}; x.readsToday = used[x.email] || 0; x.act = act[x.email] || null; if (x.act) { const qq = x.q.r, lim = qq === -1 ? Infinity : qq > 0 ? qq : x.email === owner(env) ? Infinity : READS_PER_DAY, cut = ilDay(Date.now() - 30 * DAY); x.act.full = Object.entries(x.act.d).filter(([d, n]) => d >= cut && n >= lim).length; delete x.act.d } }
      return json({ now: Date.now(), users: r.results, owner: owner(env), open: await setting(env, "open") === "1", total: tot, max: MAXTOTAL, def: { reads: READS_PER_DAY, mb: STORE_PER_USER / 1048576 } });
    }
    if (q === "activity" && m === "GET") {
      const em = String(url.searchParams.get("email") || "").toLowerCase(), a = await sget(env, "ac:" + em, true) || { s: [], d: {} };
      const qu = await quota(env, em);
      return json({ now: Date.now(), sessions: (a.s || []).slice(-300).reverse(), days: a.d || {}, reads: qu.reads === Infinity ? -1 : qu.reads });
    }
    if (q === "user" && m === "POST") {
      const b = await body(req), em = String(b.email || "").toLowerCase();
      if (b.quota) {
        const ok = v => v === null || v === -1 || (Number.isInteger(v) && v > 0 && v <= 100000);
        const cur = await sget(env, "q:" + em, true) || {}, nq = { ...cur };
        for (const [k, f] of [["r", "reads"], ["mb", "mb"]]) if (f in b.quota) { const v = b.quota[f]; if (!ok(v)) fail(400, "מכסה לא תקינה."); if (v === null) delete nq[k]; else nq[k] = v }
        if (Object.keys(nq).length) await sput(env, "q:" + em, nq); else await sdel(env, "q:" + em);
        return json({ ok: true });
      }
      if (em === owner(env)) fail(400, "אי אפשר לשנות את המנהל הראשי.");
      if (b.add) { if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(em)) fail(400, "כתובת מייל לא תקינה."); await env.DB.prepare("INSERT OR IGNORE INTO users (email,name,status,role,created) VALUES (?,?,?,?,?)").bind(em, "", "active", "user", Date.now()).run() }
      if (b.status) { if (!["active", "pending", "blocked"].includes(b.status)) fail(400, "מצב לא תקין."); await env.DB.prepare("UPDATE users SET status=? WHERE email=?").bind(b.status, em).run() }
      if (b.role) { if (!["user", "admin"].includes(b.role)) fail(400, "תפקיד לא תקין."); await env.DB.prepare("UPDATE users SET role=? WHERE email=?").bind(b.role, em).run() }
      if (b.remove) {
        const fs = await env.DB.prepare("SELECT id FROM files WHERE email=?").bind(em).all();
        for (const f of fs.results) await env.FILES.delete(f.id);
        await sdel(env, "q:" + em); await sdel(env, "gm:" + em); await sdel(env, "mp:" + em); await sdel(env, "ms:" + em); await sdel(env, "nw:" + em); await sdel(env, "ac:" + em);
        await env.DB.batch([env.DB.prepare("DELETE FROM files WHERE email=?").bind(em), env.DB.prepare("DELETE FROM data WHERE email=?").bind(em), env.DB.prepare("DELETE FROM users WHERE email=?").bind(em)]);
      }
      return json({ ok: true });
    }
    if (q === "settings" && m === "POST") { const b = await body(req); await env.DB.prepare("INSERT INTO settings (k,v) VALUES ('open',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(b.open ? "1" : "0").run(); return json({ ok: true }) }
  }
  fail(404, "לא נמצא.");
}


const READS_PER_DAY = 15, STORE_PER_USER = 100 * 1024 * 1024;
// Per-user quotas the admin can change: -1 = no limit, missing = the default. The main admin has no limits by default.
async function quota(env, email) {
  const q = await sget(env, "q:" + email, true) || {}, own = email === owner(env);
  const pick = (v, d) => v === -1 ? Infinity : v > 0 ? v : own ? Infinity : d;
  return { reads: pick(q.r, READS_PER_DAY), bytes: q.mb > 0 ? q.mb * 1048576 : pick(q.mb, STORE_PER_USER), raw: q };
}
/* activity: when each user was on the site, kept 90 days, shown only to the admin (see /privacy) */
const ACT_GAP = 10 * 60e3, ACT_KEEP = 90 * DAY;
const ilDay = t => new Date(t + 2 * 3600e3).toISOString().slice(0, 10);
async function actMark(env, email, reads) {
  const now = Date.now(), k = "ac:" + email, a = await sget(env, k, true) || { s: [], d: {} };
  a.s = a.s || []; a.d = a.d || {};
  const last = a.s[a.s.length - 1];
  if (last && now - last[1] <= ACT_GAP) last[1] = now; else a.s.push([now, now]);
  if (reads) { const d = ilDay(now); a.d[d] = (a.d[d] || 0) + reads }
  a.s = a.s.filter(x => x[1] > now - ACT_KEEP).slice(-800);
  const cut = ilDay(now - ACT_KEEP); for (const d of Object.keys(a.d)) if (d < cut) delete a.d[d];
  await sput(env, k, a);
}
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
async function aiText(env, md, msgs, max) { let r; try { r = await env.AI.run(md, { messages: msgs, max_tokens: max }) } catch (e) { if (/4006|neuron|daily|quota|allocation/i.test(String(e && e.message || e))) fail(429, "קריאת המסמכים באתר הגיעה למכסה היומית. אפשר למלא ידנית, ומחר זה יחזור לעבוד."); throw e } return r.response ?? r.choices?.[0]?.message?.content ?? "" }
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
    for (const md of [OCR_MODEL, OCR_BACKUP]) { try { text = String(await aiText(env, md, msgs, 1500)); if (text.replace(/\s/g, "").length >= 15) break } catch (e) { if (e instanceof Fail) throw e; console.error(e) } }
    if (text.replace(/\s/g, "").length < 15) fail(422, "לא הצלחתי לקרוא טקסט מהתמונה. כדאי לצלם שוב, קרוב יותר ובאור טוב.");
  }
  text = text.slice(0, 12000);
  for (const md of TXT_MODELS) {
    try { const o = parseRead(await aiText(env, md, [{ role: "user", content: READ_PROMPT(biz, text) }], 400), text); if (o) return o } catch (e) { if (e instanceof Fail) throw e; console.error(e) }
  }
  fail(502, "לא הצלחתי לקרוא את המסמך הפעם. אפשר לנסות שוב או למלא ידנית.");
}



// Small values (counters, push devices and plans) live in D1: the free plan allows far more writes there than in KV.
let kvReady = false;
async function sdb(env) { if (!kvReady) { await env.DB.exec("CREATE TABLE IF NOT EXISTS kv2 (k TEXT PRIMARY KEY, v TEXT NOT NULL, exp INTEGER)"); kvReady = true } return env.DB }
async function sget(env, k, json) { const r = await (await sdb(env)).prepare("SELECT v, exp FROM kv2 WHERE k=?").bind(k).first(); if (!r || (r.exp && r.exp < Date.now())) return null; return json ? JSON.parse(r.v) : r.v }
async function sput(env, k, v, ttl) { await (await sdb(env)).prepare("INSERT INTO kv2 (k,v,exp) VALUES (?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v, exp=excluded.exp").bind(k, typeof v === "string" ? v : JSON.stringify(v), ttl ? Date.now() + ttl * 1000 : null).run() }
async function sdel(env, k) { await (await sdb(env)).prepare("DELETE FROM kv2 WHERE k=?").bind(k).run() }
// ---------- Web Push (RFC 8291 aes128gcm + VAPID). Keys are made once and kept in KV. ----------
const PUSH_HOSTS = /^https:\/\/(fcm\.googleapis\.com|android\.googleapis\.com|updates\.push\.services\.mozilla\.com|push\.services\.mozilla\.com|web\.push\.apple\.com|[\w-]+\.notify\.windows\.com)\//;
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length } return o };
async function hmacB(key, data) { const k = await crypto.subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); return new Uint8Array(await crypto.subtle.sign("HMAC", k, data)) }
async function hkdf(salt, ikm, info, len) { const prk = await hmacB(salt, ikm); return (await hmacB(prk, cat(info, new Uint8Array([1])))).slice(0, len) }
async function vapidKeys(env) {
  let v = await env.FILES.get("__vapid", "json");
  if (!v) {
    const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
    v = { pub: b64u(await crypto.subtle.exportKey("raw", kp.publicKey)), jwk: await crypto.subtle.exportKey("jwk", kp.privateKey) };
    await env.FILES.put("__vapid", JSON.stringify(v));
  }
  return v;
}
async function encryptPush(sub, payload) {
  const ua = unb64u(sub.keys.p256dh), auth = unb64u(sub.keys.auth);
  const eph = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const as = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const uaKey = await crypto.subtle.importKey("raw", ua, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey }, eph.privateKey, 256));
  const ikm = await hkdf(auth, shared, cat(te.encode("WebPush: info\0"), ua, as), 32);
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const cek = await hkdf(salt, ikm, te.encode("Content-Encoding: aes128gcm\0"), 16);
  const nonce = await hkdf(salt, ikm, te.encode("Content-Encoding: nonce\0"), 12);
  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, cat(te.encode(payload), new Uint8Array([2]))));
  const head = new Uint8Array(21); head.set(salt); new DataView(head.buffer).setUint32(16, 4096); head[20] = 65;
  return cat(head, as, ct);
}
async function vapidAuth(env, endpoint) {
  const v = await vapidKeys(env), u = new URL(endpoint);
  const h = b64u(te.encode(JSON.stringify({ typ: "JWT", alg: "ES256" }))), c = b64u(te.encode(JSON.stringify({ aud: u.origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: "https://nihul-avodot.chemed.workers.dev/" })));
  const k = await crypto.subtle.importKey("jwk", v.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, k, te.encode(h + "." + c));
  return `vapid t=${h}.${c}.${b64u(sig)}, k=${v.pub}`;
}
async function sendPush(env, sub, msg) {
  const r = await fetch(sub.endpoint, { method: "POST", headers: { "content-encoding": "aes128gcm", "content-type": "application/octet-stream", ttl: "43200", urgency: "normal", authorization: await vapidAuth(env, sub.endpoint) }, body: await encryptPush(sub, JSON.stringify(msg)) });
  return r.status;
}
async function pushAll(env, email, msg) {
  const subs = await sget(env, "ps:" + email, true) || [];
  let sent = 0; const keep = [];
  for (const s of subs) { let st = 0; try { st = await sendPush(env, s, msg) } catch (e) { console.error(e) } if (st >= 200 && st < 300) sent++; if (st !== 404 && st !== 410) keep.push(s) }
  if (keep.length !== subs.length) { if (keep.length) await sput(env, "ps:" + email, keep); else await sdel(env, "ps:" + email) }
  return sent;
}
const ilNow = () => { const p = Object.fromEntries(new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Jerusalem", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", hourCycle: "h23" }).formatToParts(new Date()).map(x => [x.type, x.value])); return { date: `${p.year}-${p.month}-${p.day}`, hour: +p.hour } };
/* ---------- Email: each user sends to himself from his own Gmail (gmail.send only) ---------- */
async function sealKey(env) { return crypto.subtle.importKey("raw", await crypto.subtle.digest("SHA-256", te.encode("gm-seal:" + env.SESSION_KEY)), "AES-GCM", false, ["encrypt", "decrypt"]) }
async function seal(env, s) { const iv = crypto.getRandomValues(new Uint8Array(12)); return b64u(iv) + "." + b64u(new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await sealKey(env), te.encode(s)))) }
async function unseal(env, v) { const [a, b] = String(v).split("."); return td.decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64u(a) }, await sealKey(env), unb64u(b))) }
const mailPage = (msg, ok) => new Response(`<!doctype html><html lang=he dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>ניהול עבודות</title><body style="font-family:Arial,sans-serif;text-align:center;padding:60px 20px;background:#f3f4f1;color:#1d1d1b"><h1 style="font-size:22px">${ok ? "המיילים חוברו" : "החיבור לא הושלם"}</h1><p>${msg}</p><p><a href="/#settings" style="color:#1d1d1b">חזרה להגדרות</a></p>`, { status: ok ? 200 : 400, headers: { ...SEC, "content-type": "text/html; charset=utf-8" } });
async function gmailCallback(req, env, url) {
  const st = url.searchParams.get("state") || "", code = url.searchParams.get("code") || "";
  const E = /^[\w-]{20,40}$/.test(st) ? await sget(env, "gs:" + st) : null;
  if (!E) return mailPage("פג הזמן או שהקישור לא תקין. אפשר לנסות שוב מההגדרות.", false);
  await sdel(env, "gs:" + st);
  const u = await session(req, env);
  if (!u || u.email !== E) return mailPage("צריך להיות מחובר לאתר באותו חשבון. אפשר לנסות שוב מההגדרות.", false);
  if (!code) return mailPage("לא ניתן אישור לשליחת מיילים. אפשר לנסות שוב מההגדרות, בכל זמן.", false);
  const r = await fetch((env.GOOGLE_TOKEN_URL || "https://oauth2.googleapis.com/token"), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ code, client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, redirect_uri: url.origin + "/auth/gmail", grant_type: "authorization_code" }) });
  const t = await r.json().catch(() => ({}));
  if (!r.ok || !t.refresh_token || !t.id_token) return mailPage("Google לא אישר את החיבור. אפשר לנסות שוב.", false);
  if (!String(t.scope || "").includes("gmail.send")) return mailPage("צריך לסמן את האישור לשליחת מיילים במסך של Google. אפשר לנסות שוב.", false);
  let c = {}; try { c = JSON.parse(td.decode(unb64u(t.id_token.split(".")[1]))) } catch {}
  if (String(c.email || "").toLowerCase() !== E || c.aud !== env.GOOGLE_CLIENT_ID) return mailPage("נבחר חשבון גוגל אחר מזה שמחובר לאתר. צריך לבחור את " + E.replace(/[<>&"]/g, "") + ".", false);
  await sput(env, "gm:" + E, await seal(env, t.refresh_token));
  return mailPage("מעכשיו התזכורות שבחרת יגיעו לתיבה שלך, ממך אל עצמך. אפשר לכבות בכל רגע בהגדרות.", true);
}
const hEsc = s => String(s || "").replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
function cliHtml(from, subj, text) {
  const ps = String(text).split(/\n{2,}/).map(x => `<p style="margin:0 0 12px;font-size:15px;line-height:1.6">${hEsc(x).replace(/\n/g, "<br>")}</p>`).join("");
  return `<!doctype html><html lang="he" dir="rtl"><body style="margin:0;background:#f3f4f1"><div dir="rtl" style="font-family:Arial,sans-serif;color:#1d1d1b;max-width:560px;margin:0 auto;padding:0 0 24px;text-align:right"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse"><tr><td height="6" style="background:#1d1d1b;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#f5d800;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#d4006f;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#0093d3;font-size:0;line-height:0">&nbsp;</td></tr></table><div style="background:#fff;border:1px solid #d8d8d2;border-top:0;padding:20px 22px"><div style="font-size:13px;color:#666">${hEsc(from)}</div><h1 style="font-size:19px;margin:4px 0 14px">${hEsc(subj)}</h1>${ps}</div></div></body></html>`;
}
function mailHtml(m, origin, site) {
  const sec = (m.s || []).map(x => `${x.h ? `<h2 style="font-size:16px;margin:22px 0 8px;padding-top:10px;border-top:2px solid #1d1d1b">${hEsc(x.h)}</h2>` : ""}${x.L.map(l => `<p style="margin:0 0 8px;font-size:15px;line-height:1.5">${hEsc(l)}</p>`).join("")}`).join("");
  return `<!doctype html><html lang="he" dir="rtl"><body style="margin:0;background:#f3f4f1"><div dir="rtl" style="font-family:Arial,sans-serif;color:#1d1d1b;max-width:560px;margin:0 auto;padding:0 0 24px;text-align:right"><table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border-collapse:collapse"><tr><td height="6" style="background:#1d1d1b;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#f5d800;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#d4006f;font-size:0;line-height:0">&nbsp;</td><td height="6" style="background:#0093d3;font-size:0;line-height:0">&nbsp;</td></tr></table><div style="background:#fff;border:1px solid #d8d8d2;border-top:0;padding:20px 22px"><div style="font-size:13px;color:#666">ניהול עבודות</div><h1 style="font-size:20px;margin:4px 0 6px">${hEsc(m.t)}</h1>${sec}<p style="margin:22px 0 0"><a href="${origin}/" style="display:inline-block;background:#1d1d1b;color:#fff;text-decoration:none;padding:10px 18px;font-size:15px">כניסה למערכת</a></p></div><p style="font-size:12px;color:#777;padding:10px 22px">${m.foot ? hEsc(m.foot) : (site ? "המייל נשלח מאתר ניהול עבודות, כי ביקשת תזכורות במייל." : "המייל נשלח מהתיבה שלך אל עצמך, כי ביקשת תזכורות במייל.") + " לכיבוי: באתר, הגדרות וגיבוי, תזכורות במייל."}</p></div></body></html>`;
}
const b64s = s => { const b = te.encode(s); let o = ""; for (let i = 0; i < b.length; i += 0x8000) o += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(o) };
async function relaySend(env, email, m, strict) {
  const day = new Date().toISOString().slice(0, 10), ck = "rc:" + day, n = +(await sget(env, ck) || 0);
  if (n >= 95) { if (strict) fail(429, "האתר שלח היום את מכסת המיילים היומית. אפשר לנסות מחר."); return false }
  await sput(env, ck, String(n + 1), 2 * 86400);
  let r; try { r = await fetch(env.MAIL_RELAY_URL, { method: "POST", headers: { "content-type": "text/plain;charset=utf-8" }, body: JSON.stringify({ key: env.MAIL_RELAY_KEY, to: email, replyTo: m.r || "", subject: m.t, html: mailHtml(m, "https://nihul-avodot.chemed.workers.dev", true) }), redirect: "follow" }) } catch (e) { r = null }
  const o = r ? await r.json().catch(() => ({})) : {};
  if (!o.ok) { console.error("relay", r && r.status, JSON.stringify(o).slice(0, 200)); if (strict) fail(502, "שליחת המייל לא הצליחה. נסו שוב מאוחר יותר."); return false }
  return true;
}
async function mailSend(env, email, m, strict) {
  if (!m.to && env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY && !m.r && !m.att && await sget(env, "ms:" + email)) return relaySend(env, email, m, strict);
  const enc = await sget(env, "gm:" + email);
  if (!enc) { if (!m.to && env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY && await sget(env, "ms:" + email)) return relaySend(env, email, m, strict); if (strict) fail(400, "המיילים לא מחוברים. צריך להפעיל קודם."); return false }
  const tr = await fetch((env.GOOGLE_TOKEN_URL || "https://oauth2.googleapis.com/token"), { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ client_id: env.GOOGLE_CLIENT_ID, client_secret: env.GOOGLE_CLIENT_SECRET, refresh_token: await unseal(env, enc), grant_type: "refresh_token" }) });
  const tk = await tr.json().catch(() => ({}));
  if (!tr.ok || !tk.access_token) { if (tk.error === "invalid_grant") { await sdel(env, "gm:" + email); await sdel(env, "mp:" + email) } if (strict) fail(400, "Google לא אישר את השליחה. כנראה ההרשאה בוטלה, וצריך לחבר מחדש."); return false }
  const wrap = x => x.replace(/.{76}/g, "$&\r\n"), hdr = [`From: =?UTF-8?B?${b64s(m.from || "ניהול עבודות")}?= <${email}>`, `To: <${m.to || email}>`, ...(m.r && /^[^@\s<>]+@[^@\s<>]+$/.test(m.r) ? [`Reply-To: <${m.r}>`] : []), `Subject: =?UTF-8?B?${b64s(m.t)}?=`, "MIME-Version: 1.0"], html = wrap(b64s(m.html || mailHtml(m, "https://nihul-avodot.chemed.workers.dev")));
  let raw;
  if (m.att && m.att.length) { const bd = "nb" + rnd(16); raw = [...hdr, `Content-Type: multipart/mixed; boundary="${bd}"`, "", `--${bd}`, "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64", "", html, ...m.att.flatMap(a => [`--${bd}`, `Content-Type: ${a.mime}; name="${a.n}"`, `Content-Disposition: attachment; filename="${a.n}"`, "Content-Transfer-Encoding: base64", "", wrap(a.b64)]), `--${bd}--`, ""].join("\r\n") }
  else if (m.plain != null) raw = [...hdr, "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "", wrap(b64s(m.plain))].join("\r\n");
  else raw = [...hdr, "Content-Type: text/html; charset=UTF-8", "Content-Transfer-Encoding: base64", "", html].join("\r\n");
  const r = await fetch((env.GMAIL_SEND_URL || "https://gmail.googleapis.com/gmail/v1/users/me/messages/send"), { method: "POST", headers: { authorization: "Bearer " + tk.access_token, "content-type": "application/json" }, body: JSON.stringify({ raw: b64u(te.encode(raw)) }) });
  if (!r.ok) { console.error("gmail", r.status, await r.text()); if (strict) fail(502, "השליחה דרך Gmail לא הצליחה. נסו שוב מאוחר יותר."); return false }
  return true;
}
async function mailRun(env, now) {
  const rows = (await (await sdb(env)).prepare("SELECT k FROM kv2 WHERE k LIKE 'mp:%'").all()).results || [];
  for (const row of rows) {
    const email = row.k.slice(3);
    try {
      const plan = await sget(env, "mp:" + email, true);
      if (!plan || plan.h !== now.hour || !plan.d || !plan.d[now.date]) continue;
      if (await sget(env, "md:" + email) === now.date) continue;
      const u = await env.DB.prepare("SELECT status FROM users WHERE email=?").bind(email).first();
      if (!u || (u.status !== "active" && email !== owner(env))) continue;
      await sput(env, "md:" + email, now.date, 3 * 86400);
      await mailSend(env, email, plan.d[now.date]);
    } catch (e) { console.error(e) }
  }
}
async function morningRun(env) {
  const now = ilNow(), db = await sdb(env);
  if (now.hour === 3) await db.prepare("DELETE FROM kv2 WHERE exp IS NOT NULL AND exp < ?").bind(Date.now()).run();
  const rows = (await db.prepare("SELECT k FROM kv2 WHERE k LIKE 'ps:%'").all()).results || [];
  for (const row of rows) {
    const email = row.k.slice(3);
    try {
      const plan = await sget(env, "pp:" + email, true);
      if (!plan || plan.h !== now.hour || !plan.d || !plan.d[now.date]) continue;
      if (await sget(env, "pd:" + email) === now.date) continue;
      const u = await env.DB.prepare("SELECT status FROM users WHERE email=?").bind(email).first();
      if (!u || (u.status !== "active" && email !== String(env.OWNER_EMAIL || "").toLowerCase())) continue;
      await sput(env, "pd:" + email, now.date, 3 * 86400);
      await pushAll(env, email, { ...plan.d[now.date], tag: "morning" });
    } catch (e) { console.error(e) }
  }
  if (env.GOOGLE_CLIENT_SECRET || (env.MAIL_RELAY_URL && env.MAIL_RELAY_KEY)) await mailRun(env, now);
}


// ---------- Live Google Sheets link (opt-in): a secret per-user URL that returns CSV for IMPORTDATA ----------
const csvCell = v => { v = v == null ? "" : String(v); return /[",\n\r]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v };
const dmy = d => /^\d{4}-\d{2}-\d{2}/.test(d || "") ? d.slice(8, 10) + "/" + d.slice(5, 7) + "/" + d.slice(0, 4) : "";
const SHEET_KINDS = ["jobs", "tasks", "receipts", "payments"];
function sheetCsv(d, kind) {
  const jobs = Array.isArray(d.jobs) ? d.jobs : [], st = id => (d.stages || []).find(x => x.id === id), of = id => (d.offers || []).find(x => x.id === id), today = ilNow().date;
  const place = j => { const r = st(j.stage)?.role; return r === "paid" ? "ארכיון" : r === "unpaid" ? "הסתיים ולא שולם" : of(j.offer)?.role === "lost" ? "הצעה שלא נסגרה" : "פעילה" };
  const paid = j => st(j.stage)?.role === "paid" || (!!j.balDate && j.balDate <= today);
  const num = v => v == null || v === "" || isNaN(+v) ? "" : +v, yn = b => b ? "כן" : "לא", line = t => String(t || "").split("\n")[0];
  let rows;
  if (kind === "jobs") rows = [["מוסד", "איש קשר", "עבודה", "מקום", "שלב", "מצב הצעה", "תאריך פנייה", "דד ליין", "מחיר", "מקדמה", "תאריך מקדמה", "יתרה לתשלום", "נשלחה דרישת תשלום", "תאריך תשלום היתרה", "נשלחה קבלה", "הערות"],
    ...jobs.map(j => [j.org, j.contact, j.req, place(j), st(j.stage)?.name || "", of(j.offer)?.name || "", dmy(j.inquiry), dmy(j.deadline), num(j.price), num(j.advSum), dmy(j.advDate), paid(j) ? 0 : num((+j.price || 0) - (+j.advSum || 0)), yn(j.demand), dmy(j.balDate), yn(j.receipt), j.notes])];
  else if (kind === "tasks") { const P = { high: "דחוף", normal: "רגיל", low: "לא דחוף" }; rows = [["משימה", "תאריך יעד", "דחיפות", "בוצעה", "תאריך סיום", "עבודה קשורה", "הערות"], ...(d.tasks || []).map(t => { const j = jobs.find(x => x.id === t.job); return [t.title, dmy(t.due), P[t.prio] || "רגיל", yn(t.done), dmy(t.doneAt), j ? [j.org, line(j.req)].filter(Boolean).join(" - ") : "", t.notes] })] }
  else if (kind === "receipts") rows = [["תאריך", "לקוח", "מספר קבלה", "סכום", "הכסף בבנק", "תאריך בבנק", "הערות", "שם הקובץ"], ...(d.receipts || []).map(r => [dmy(r.date), r.client, r.num, num(r.sum), yn(r.bank), dmy(r.bankDate), r.notes, r.fname])];
  else { rows = [["תאריך", "מוסד", "עבודה", "סוג", "סכום"]]; for (const j of jobs) { if (+j.advSum) rows.push([dmy(j.advDate), j.org, line(j.req), "מקדמה", +j.advSum]); const g = (+j.price || 0) - (+j.advSum || 0); if (paid(j) && g > 0) rows.push([dmy(j.balDate), j.org, line(j.req), "יתרה", g]) } }
  return rows.map(r => r.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
async function sheetServe(env, token, kind) {
  if (!/^[\w-]{30,50}$/.test(token) || !SHEET_KINDS.includes(kind)) return new Response("לא נמצא", { status: 404 });
  const email = await sget(env, "sk:" + token);
  if (!email) return new Response("הקישור בוטל. אפשר ליצור קישור חדש בהגדרות האתר.", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
  const u = await env.DB.prepare("SELECT status FROM users WHERE email=?").bind(email).first();
  if (!u || u.status === "blocked") return new Response("אין גישה", { status: 403 });
  const row = await env.DB.prepare("SELECT json FROM data WHERE email=?").bind(email).first();
  let d = {}; try { d = row ? JSON.parse(row.json) : {} } catch {}
  return new Response(sheetCsv(d, kind), { headers: { "content-type": "text/csv; charset=utf-8", "cache-control": "private, max-age=300", "x-robots-tag": "noindex", ...SEC } });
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
const SW = `self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{if(e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>new Response('<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width"><body dir=rtl style="font-family:Arial;text-align:center;padding:60px"><h1>אין חיבור לאינטרנט</h1><p>המערכת שומרת הכול באתר, ולכן צריך חיבור. נסו שוב כשהחיבור יחזור.</p>',{headers:{'content-type':'text/html; charset=utf-8'}})))});
self.addEventListener('push',e=>{let d={};try{d=e.data.json()}catch(x){d={b:e.data?e.data.text():''}}e.waitUntil(self.registration.showNotification(d.t||'ניהול עבודות',{body:d.b||'',icon:'/a/icon-192.png',badge:'/a/badge.png',dir:'rtl',lang:'he',tag:d.tag||'nihul',data:{u:d.u||'/'}}))});
self.addEventListener('notificationclick',e=>{e.notification.close();e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(cs=>{for(const c of cs){if(c.url.startsWith(self.location.origin)&&'focus' in c)return c.focus()}return self.clients.openWindow(e.notification.data&&e.notification.data.u||'/')}))});`;

export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(morningRun(env)) },
  async fetch(req, env) {
    const url = new URL(req.url);
    try {
      if (url.pathname.startsWith("/api/")) return await api(req, env, url);
      if (url.pathname === "/" || url.pathname === "/index.html") {
        const page = await appHtml(env); if (!page) return new Response("<!doctype html><meta charset=utf-8><body dir=rtl style=\"font-family:Arial;text-align:center;padding:60px\"><h1>האתר בהקמה</h1><p>נסו שוב בעוד כמה דקות.</p>", { status: 503, headers: { "content-type": "text/html; charset=utf-8" } });
        return new Response(page, { headers: { ...SEC, "content-type": "text/html; charset=utf-8", "cache-control": "no-cache", "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-src 'self' blob:; object-src 'self' blob:; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" } });
      }
      if (url.pathname === "/auth/gmail") return await gmailCallback(req, env, url);
      { const sm = url.pathname.match(/^\/s\/([\w-]+)\/(\w+)\.csv$/); if (sm) return await sheetServe(env, sm[1], sm[2]) }
      if (url.pathname === "/manifest.webmanifest") return new Response(MANIFEST, { headers: { "content-type": "application/manifest+json; charset=utf-8", "cache-control": "public, max-age=3600" } });
      if (url.pathname === "/sw.js") return new Response(SW, { headers: { "content-type": "text/javascript; charset=utf-8", "cache-control": "no-cache" } });
      if (/^\/a\/[a-z0-9-]+\.(png|webp|svg|jpg|woff2)$/.test(url.pathname)) return await pub(url.pathname.slice(3));
      if (url.pathname === "/privacy") return new Response('<!doctype html><html lang=he dir=rtl><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>מדיניות פרטיות – ניהול עבודות</title><body style="font-family:Arial,sans-serif;max-width:720px;margin:40px auto;padding:0 20px;line-height:1.7;color:#222"><h1>מדיניות פרטיות – ניהול עבודות</h1><p>האתר משמש לניהול עבודות, משימות וקבלות אישיות.</p><h2>מה נשמר</h2><p>בכניסה עם Google נשמרים רק כתובת המייל והשם שלך, כדי לזהות אותך. הנתונים שאתה מזין (עבודות, משימות, הגדרות וקבצים שאתה מעלה) נשמרים בשרת האתר, בחשבון נפרד שרק אתה יכול לראות.</p><p>כדי לקבוע מכסות שימוש נשמרים גם מועדי הכניסה והיציאה מהאתר ומספר המסמכים שנקראו בכל יום, בלי פירוט של מה נעשה באתר. רק מנהל האתר רואה אותם, והם נמחקים לבד אחרי 90 יום.</p><h2>מה לא עושים</h2><p>האתר אינו ניגש לדרייב או ליומן שלך ואינו קורא את המיילים שלך. הוא אינו מוכר מידע ואינו מעביר אותו לאף גורם. אין פרסומות ואין מעקב פרסומי.</p><h2>תזכורות במייל (רק אם בחרת)</h2><p>אם הפעלת בהגדרות תזכורות במייל, הן נשלחות מכתובת ה-Gmail של האתר אל כתובת המייל שאיתה נכנסת. לשם כך האתר משתמש רק בכתובת שלך ובתוכן התזכורת, ואפשר לכבות בכל רגע בהגדרות.</p><p>אפשרות נוספת: אם בחרת לשלוח את התזכורות מהתיבה שלך, אתה נותן לאתר הרשאת Google אחת בלבד: שליחת מיילים (gmail.send). האתר משתמש בה רק כדי לשלוח מהתיבה שלך אל הכתובת שלך את התזכורות שבחרת. אין לו הרשאה לקרוא, למחוק או לשנות מיילים, והוא אינו שולח לאף כתובת אחרת. ההרשאה נשמרת מוצפנת, ואפשר לבטל אותה בכל רגע בהגדרות האתר (כפתור ניתוק) או בחשבון Google שלך. השימוש במידע שמתקבל מממשקי Google עומד במדיניות Google API Services User Data Policy, כולל דרישות השימוש המוגבל (Limited Use).</p><h2>מחיקה</h2><p>אפשר למחוק כל נתון מתוך המערכת, ולבקש ממנהל האתר למחוק את החשבון כולו.</p></body></html>', { headers: { ...SEC, "content-type": "text/html; charset=utf-8" } });
      if (url.pathname === "/favicon.ico") return new Response(null, { status: 204 });
      return new Response("לא נמצא", { status: 404, headers: { "content-type": "text/plain; charset=utf-8" } });
    } catch (e) {
      if (e instanceof Fail) return json({ error: e.message }, e.s);
      console.error(e); return json({ error: "משהו השתבש. נסו שוב." }, 500);
    }
  }
};
