import { connect } from "cloudflare:sockets";

// WBR API — authentication, admin OTP, posts and centralized Gmail delivery.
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
const dec = new TextDecoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
const standardB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const sha256 = async value => b64(await crypto.subtle.digest("SHA-256", enc.encode(value)));
const PBKDF2_ITERATIONS = 100000;
const makeHash = async (password, salt) => {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, key, 256
  );
  return `pbkdf2${PBKDF2_ITERATIONS}${salt}${b64(bits)}`;
};
const checkHash = async (password, stored) => {
  const [scheme, rounds, salt, digest] = String(stored || "").split("$");
  if (scheme !== "pbkdf2" || rounds !== String(PBKDF2_ITERATIONS) || !salt || !digest) return false;
  return (await makeHash(password, salt)) === stored;
};
const cookieToken = request => {
  const cookie = request.headers.get("Cookie") || "";
  const found = cookie.split(";").map(x => x.trim()).find(x => x.startsWith("wbr_session="));
  return found ? found.slice("wbr_session=".length) : null;
};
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
async function limited(db, key, max = 10, windowSeconds = 900) {
  const now = Math.floor(Date.now() / 1000);
  const row = await db.prepare(
    "SELECT COUNT(*) AS count FROM login_attempts WHERE identifier=? AND created_at>?"
  ).bind(key, now - windowSeconds).first();
  await db.prepare("INSERT INTO login_attempts(identifier,created_at) VALUES(?,?)").bind(key, now).run();
  return (row?.count || 0) < max;
}

function base64Utf8(value) {
  const bytes = enc.encode(String(value));
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary).replace(/.{1,76}/g, "$&\r\n").trim();
}
function encodedHeader(value) {
  return "=?UTF-8?B?" + standardB64(enc.encode(String(value))) + "?=";
}
function cleanHeader(value) {
  return String(value || "").replace(/[\r\n]+/g, " ").trim();
}

// Central WBR mail sender. All WBR transactional and announcement mail should use this function.
async function sendWbrMail(env, { to, subject, text, html }) {
  const fromAddress = String(env.GMAIL_USER || "").trim();
  const password = String(env.GMAIL_APP_PASSWORD || "").replace(/\s/g, "");
  const senderName = cleanHeader(env.GMAIL_SENDER_NAME || "WBR");
  const recipient = String(to || "").trim();
  if (!fromAddress || !password || !recipient) throw new Error("WBR e-posta ayarları eksik.");
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fromAddress) ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(recipient))
    throw new Error("E-posta adresi biçimi geçersiz.");

  const boundary = "wbr_" + crypto.randomUUID().replace(/-/g, "");
  const message = [
    `From: ${encodedHeader(senderName)} <${fromAddress}>`,
    `To: <${recipient}>`,
    `Subject: ${encodedHeader(cleanHeader(subject))}`,
    "MIME-Version: 1.0",
    `Content-Type: multipart/alternative; boundary="${boundary}"`,
    "",
    `--${boundary}`,
    "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    base64Utf8(text || ""),
    `--${boundary}`,
    "Content-Type: text/html; charset=UTF-8",
    "Content-Transfer-Encoding: base64",
    "",
    base64Utf8(html || `<p>${String(text || "").replace(/[&<>"]/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))}</p>`),
    `--${boundary}--`,
    ""
  ].join("\r\n");

  const socket = connect({ hostname: "smtp.gmail.com", port: 465 }, { secureTransport: "on" });
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  let buffer = "";
  async function readReply() {
    const lines = [];
    while (true) {
      let at;
      while ((at = buffer.indexOf("\r\n")) >= 0) {
        const line = buffer.slice(0, at);
        buffer = buffer.slice(at + 2);
        lines.push(line);
        if (/^\d{3} /.test(line)) return { code: Number(line.slice(0, 3)), text: lines.join("\n") };
      }
      const part = await reader.read();
      if (part.done) throw new Error("Gmail bağlantısı beklenmedik şekilde kapandı.");
      buffer += dec.decode(part.value, { stream: true });
    }
  }
  async function command(line, expected) {
    await writer.write(enc.encode(line + "\r\n"));
    const reply = await readReply();
    if (!expected.includes(reply.code))
      throw new Error("Gmail SMTP yanıtı: " + reply.code);
    return reply;
  }
  try {
    await socket.opened;
    let greeting = await readReply();
    if (greeting.code !== 220) throw new Error("Gmail SMTP bağlantısı kurulamadı.");
    await command("EHLO wbr-api", [250]);
    await command("AUTH LOGIN", [334]);
    await command(standardB64(enc.encode(fromAddress)), [334]);
    await command(standardB64(enc.encode(password)), [235]);
    await command("MAIL FROM:<" + fromAddress + ">", [250]);
    await command("RCPT TO:<" + recipient + ">", [250, 251]);
    await command("DATA", [354]);
    const safeMessage = message.replace(/\n\./g, "\n..");
    await writer.write(enc.encode(safeMessage + ".\r\n"));
    const sent = await readReply();
    if (sent.code !== 250) throw new Error("Gmail e-postayı kabul etmedi: " + sent.code);
    await command("QUIT", [221]);
    return { messageId: boundary + "@wbr" };
  } finally {
    try { await reader.cancel(); } catch {}
    try { await writer.close(); } catch {}
    try { await socket.close(); } catch {}
  }
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
    const url = new URL(request.url);
    const db = env.DB;

    try {
      if (url.pathname === "/api/health" && request.method === "GET")
        return json({ ok: true, service: "WBR API", mailConfigured: !!(env.GMAIL_USER && env.GMAIL_APP_PASSWORD) });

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
          notice: "Hesap oluşturuldu. E-posta doğrulama akışı ayrıca etkinleştirilecek."
        }, 201);
      }

      if (url.pathname === "/api/admin/request-code" && request.method === "POST") {
        const configuredRecipient = String(env.WBR_ADMIN_EMAIL || "tfyebligiedittvshorts@gmail.com").trim().toLowerCase().replace("tfyebirligiedittvshorts@gmail.com", "tfyebligiedittvshorts@gmail.com");
        if (!configuredRecipient || !env.GMAIL_USER || !env.GMAIL_APP_PASSWORD)
          return error("Yönetici e-posta sistemi yapılandırılmamış.", 503);
        if (!await limited(db, "admin-email-code", 4, 900))
          return error("Çok fazla kod isteği. 15 dakika sonra tekrar dene.", 429);
        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
        const expiresAt = Math.floor(Date.now() / 1000) + 300;
        const codeHash = await sha256(code + ":" + env.GMAIL_APP_PASSWORD);
        await db.prepare(
          "INSERT INTO admin_login_codes(id,code_hash,expires_at,attempts,created_at) VALUES(1,?,?,0,?) " +
          "ON CONFLICT(id) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,created_at=excluded.created_at"
        ).bind(codeHash, expiresAt, Math.floor(Date.now() / 1000)).run();
        try {
          await sendWbrMail(env, {
            to: configuredRecipient,
            subject: "WBR yönetici giriş kodu",
            text: "WBR yönetim paneline giriş kodun: " + code + "\n\nBu kod 5 dakika geçerlidir. Bu isteği sen yapmadıysan bu e-postayı yok say.",
            html: "<div style='font-family:Arial,sans-serif;background:#080808;color:#fff;padding:28px;border-radius:12px'><h2>WBR Yönetici Girişi</h2><p>Tek kullanımlık giriş kodun:</p><div style='font-size:32px;font-weight:700;letter-spacing:8px;padding:16px 0'>" + code + "</div><p style='color:#aaa'>Kod 5 dakika geçerlidir. Bu isteği sen yapmadıysan e-postayı yok say.</p></div>"
          });
        } catch (mailError) {
          await db.prepare("DELETE FROM admin_login_codes WHERE id=1").run();
          throw mailError;
        }
        return json({ ok: true, expiresIn: 300, message: "Altı haneli kod yönetici e-posta adresine gönderildi." });
      }

      if (url.pathname === "/api/admin/verify-code" && request.method === "POST") {
        const body = await request.json();
        const code = String(body.code || "").trim();
        if (!/^\d{6}$/.test(code)) return error("Altı haneli kodu gir.");
        if (!await limited(db, "admin-code-verify", 8, 900))
          return error("Çok fazla doğrulama denemesi. Daha sonra tekrar dene.", 429);
        const row = await db.prepare(
          "SELECT code_hash,expires_at,attempts FROM admin_login_codes WHERE id=1"
        ).first();
        if (!row || row.expires_at < Math.floor(Date.now() / 1000) || row.attempts >= 5) {
          await db.prepare("DELETE FROM admin_login_codes WHERE id=1").run();
          return error("Kodun süresi dolmuş. WBR yazarak yeni kod iste.", 401);
        }
        const expected = await sha256(code + ":" + env.GMAIL_APP_PASSWORD);
        if (expected !== row.code_hash) {
          await db.prepare("UPDATE admin_login_codes SET attempts=attempts+1 WHERE id=1").run();
          return error("Kod hatalı.", 401);
        }
        await db.prepare("DELETE FROM admin_login_codes WHERE id=1").run();
        let admin = await db.prepare(
          "SELECT id,username,email,role FROM users WHERE username='WBR' COLLATE NOCASE AND role='admin' LIMIT 1"
        ).first();
        if (!admin) {
          // First successful mailbox verification securely bootstraps the reserved WBR admin account.
          const adminId = id();
          const randomPassword = b64(crypto.getRandomValues(new Uint8Array(32)));
          const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
          const passwordHash = await makeHash(randomPassword, salt);
          await db.prepare(
            "INSERT INTO users(id,username,email,password_hash,role,email_verified) VALUES(?,'WBR',NULL,?,'admin',1)"
          ).bind(adminId, passwordHash).run();
          await db.prepare(
            "INSERT INTO admin_setup(id,completed,password_hash,updated_at) VALUES(1,1,?,CURRENT_TIMESTAMP) " +
            "ON CONFLICT(id) DO UPDATE SET completed=1,password_hash=excluded.password_hash,updated_at=CURRENT_TIMESTAMP"
          ).bind(passwordHash).run();
          admin = { id: adminId, username: "WBR", email: null, role: "admin" };
        }
        const token = await createSession(db, admin.id);
        return json({ ok: true, token, user: admin, message: "WBR yönetici girişi başarılı." });
      }

      if (url.pathname === "/api/login" && request.method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        const password = String(body.password || "");
        if (username.toUpperCase() === "WBR")
          return error("WBR hesabı altı haneli e-posta koduyla giriş yapar.", 400);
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
        return json({ ok: true, message: "WBR yönetici hesabı oluşturuldu. Sonraki girişler e-posta koduyla yapılır." }, 201);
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
        if (type === "poll") {
          const options = (Array.isArray(body.options) ? body.options : [])
            .map(x => String(x).trim().slice(0, 120)).filter(Boolean).slice(0, 8);
          if (options.length < 2) return error("Anket için en az iki seçenek gerekli.");
          await db.prepare(
            "INSERT INTO posts(id,type,title,body,status,created_by) VALUES(?,?,?,?,'published',?)"
          ).bind(postId, type, String(body.title || "").slice(0, 140),
            String(body.body || "").slice(0, 12000), user.id).run();
          for (const label of options)
            await db.prepare("INSERT INTO poll_options(id,post_id,label) VALUES(?,?,?)")
              .bind(id(), postId, label).run();
        } else {
          await db.prepare(
            "INSERT INTO posts(id,type,title,body,status,created_by) VALUES(?,?,?,?,'published',?)"
          ).bind(postId, type, String(body.title || "").slice(0, 140),
            String(body.body || "").slice(0, 12000), user.id).run();
        }
        return json({ ok: true, id: postId }, 201);
      }

      return error("Endpoint bulunamadı.", 404);
    } catch (err) {
      // Never expose credentials or raw SMTP protocol data to the browser.
      return error(err instanceof Error ? err.message : "Sunucu hatası.", 500);
    }
  }
};
