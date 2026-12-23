// WBR server-side API (Cloudflare Worker entrypoint)
const ALLOWED_ORIGIN = "https://wbr-5bo.pages.dev";
const cors = {
  "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
  "Access-Control-Allow-Credentials": "true",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Vary": "Origin"
};
const json = (data, status = 200, extra = {}) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...cors, ...extra }
  });
const error = (message, status = 400) => json({ ok: false, error: message }, status);
const enc = new TextEncoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const sha256 = async value => b64(await crypto.subtle.digest("SHA-256", enc.encode(value)));
const makeHash = async (password, salt) => {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: 210000, hash: "SHA-256" }, key, 256
  );
  return `pbkdf2$210000$${salt}$${b64(bits)}`;
};
const checkHash = async (password, stored) => {
  const [scheme, rounds, salt] = String(stored || "").split("$");
  if (scheme !== "pbkdf2" || rounds !== "210000" || !salt) return false;
  return (await makeHash(password, salt)) === stored;
};
const cookieToken = request => {
  const cookie = request.headers.get("Cookie") || "";
  const found = cookie.split(";").map(x => x.trim()).find(x => x.startsWith("wbr_session="));
  return found ? found.slice("wbr_session=".length) : null;
};
const sessionCookie = token =>
  `wbr_session=${token}; Path=/; HttpOnly; Secure; SameSite=None; Max-Age=1209600`;
const id = () => crypto.randomUUID();

async function getUser(request, db) {
  const auth = request.headers.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : cookieToken(request);
  if (!token) return null;
  return db.prepare(`
    SELECT u.id, u.username, u.email, u.role
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?
  `).bind(await sha256(token), Math.floor(Date.now() / 1000)).first();
}
async function createSession(db, userId) {
  const token = b64(crypto.getRandomValues(new Uint8Array(32)));
  await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)")
    .bind(await sha256(token), userId, Math.floor(Date.now() / 1000) + 1209600).run();
  return token;
}
async function limited(db, key) {
  const now = Math.floor(Date.now() / 1000);
  const row = await db.prepare(
    "SELECT COUNT(*) AS count FROM login_attempts WHERE identifier=? AND created_at>?"
  ).bind(key, now - 900).first();
  await db.prepare("INSERT INTO login_attempts(identifier,created_at) VALUES(?,?)").bind(key, now).run();
  return (row?.count || 0) < 10;
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const url = new URL(request.url);
    const db = env.DB;

    try {
      if (url.pathname === "/api/health" && request.method === "GET")
        return json({ ok: true, service: "WBR API" });

      if (url.pathname === "/api/register" && request.method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!/^[a-zA-Z0-9_]{3,24}$/.test(username) || username.toLowerCase() === "wbr")
          return error("Kullanıcı adı geçersiz veya rezerve edilmiş.");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return error("E-posta adresi geçersiz.");
        if (password.length < 10 || password.length > 128) return error("Şifre 10-128 karakter olmalı.");
        if (!await limited(db, "register:" + email)) return error("Çok fazla deneme. Daha sonra tekrar dene.", 429);
        const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
        const userId = id();
        try {
          await db.prepare(
            "INSERT INTO users(id,username,email,password_hash,role,email_verified) VALUES(?,?,?,?,'user',0)"
          ).bind(userId, username, email, await makeHash(password, salt)).run();
        } catch {
          return error("Bu kullanıcı adı veya e-posta zaten kayıtlı.");
        }
        const token = await createSession(db, userId);
        return json({
          ok: true, token, user: { id: userId, username, email, role: "user" },
          notice: "E-posta doğrulama servisi henüz bağlanmadı."
        }, 201);
      }

      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        const password = String(body.password || "");
        if (!username || !password) return error("Kullanıcı adı/e-posta ve şifre gerekli.");
        if (!await limited(db, "login:" + username.toLowerCase()))
          return error("Çok fazla giriş denemesi. 15 dakika sonra tekrar dene.", 429);
        const user = await db.prepare(
          "SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1"
        ).bind(username, username).first();
        if (!user || !await checkHash(password, user.password_hash))
          return error("Giriş bilgileri hatalı.", 401);
        const token = await createSession(db, user.id);
        return json({
          ok: true, token,
          user: { id: user.id, username: user.username, email: user.email, role: user.role }
        }, 200);
      }

      if (url.pathname === "/api/me" && request.method === "GET") {
        const user = await getUser(request, db);
        return user ? json({ ok: true, user }) : error("Oturum bulunamadı.", 401);
      }

      if (url.pathname === "/api/logout" && request.method === "POST") {
        const auth = request.headers.get("Authorization") || "";
        const token = auth.startsWith("Bearer ") ? auth.slice(7) : cookieToken(request);
        if (token) await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256(token)).run();
        return json({ ok: true });
      }

      if (url.pathname === "/api/admin/setup" && request.method === "POST") {
        const state = await db.prepare("SELECT completed FROM admin_setup WHERE id=1").first();
        if (state?.completed) return error("Yönetici kurulumu daha önce tamamlanmış.", 409);
        const body = await request.json();
        if (!env.ADMIN_SETUP_TOKEN || body.setupToken !== env.ADMIN_SETUP_TOKEN)
          return error("Kurulum anahtarı geçersiz.", 403);
        const password = String(body.password || "");
        if (password.length < 14 || password.length > 128)
          return error("Yönetici şifresi en az 14 karakter olmalı.");
        const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = await makeHash(password, salt);
        const userId = id();
        await db.prepare(
          "INSERT INTO users(id,username,email,password_hash,role,email_verified) VALUES(?,'WBR',NULL,?,'admin',1)"
        ).bind(userId, passwordHash).run();
        await db.prepare(
          "INSERT INTO admin_setup(id,completed,password_hash,updated_at) VALUES(1,1,?,CURRENT_TIMESTAMP) " +
          "ON CONFLICT(id) DO UPDATE SET completed=1,password_hash=excluded.password_hash,updated_at=CURRENT_TIMESTAMP"
        ).bind(passwordHash).run();
        const token = await createSession(db, userId);
        return json({ ok: true, token, message: "WBR yönetici hesabı oluşturuldu." }, 201);
      }

      if (url.pathname === "/api/posts" && request.method === "GET") {
        const rows = await db.prepare(
          "SELECT p.id,p.type,p.title,p.body,p.media_key,p.cover_key,p.created_at," +
          "o.id AS option_id,o.label AS option_label FROM posts p " +
          "LEFT JOIN poll_options o ON o.post_id=p.id WHERE p.status='published' " +
          "ORDER BY p.created_at DESC LIMIT 100"
        ).all();
        return json({ ok: true, posts: rows.results || [] });
      }

      if (url.pathname === "/api/admin/posts" && request.method === "POST") {
        const user = await getUser(request, db);
        if (user?.role !== "admin") return error("Yönetici yetkisi gerekli.", 403);
        const body = await request.json();
        const type = String(body.type || "");
        if (!["promo", "text", "poll", "video", "photo"].includes(type)) return error("İçerik türü geçersiz.");
        if (type === "video" || type === "photo")
          return error("Video/fotoğraf yüklemek için Cloudflare R2 deposu etkinleştirilmeli.", 503);
        const postId = id();
        await db.prepare(
          "INSERT INTO posts(id,type,title,body,status,created_by) VALUES(?,?,?,?,'published',?)"
        ).bind(postId, type, String(body.title || "").slice(0, 140),
          String(body.body || "").slice(0, 12000), user.id).run();
        if (type === "poll") {
          const options = (Array.isArray(body.options) ? body.options : [])
            .map(x => String(x).trim().slice(0, 120)).filter(Boolean).slice(0, 8);
          if (options.length < 2) return error("Anket için en az iki seçenek gerekli.");
          for (const label of options)
            await db.prepare("INSERT INTO poll_options(id,post_id,label) VALUES(?,?,?)")
              .bind(id(), postId, label).run();
        }
        return json({ ok: true, id: postId }, 201);
      }

      return error("Endpoint bulunamadı.", 404);
    } catch {
      return error("Sunucu hatası.", 500);
    }
  }
};