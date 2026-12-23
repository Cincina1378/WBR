import { connect } from "cloudflare:sockets";

// WBR API — authentication, admin OTP, posts and centralized Gmail delivery.
const cors = {
  "Access-Control-Allow-Origin": "*",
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
async function limited(db, key, max = 10, windowSeconds = 180) {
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
      if (url.pathname === "/api/pulse" && request.method === "GET") {
        const now=Math.floor(Date.now()/1000);
        const [sessions,users,posts]=await Promise.all([
          db.prepare("SELECT COUNT(*) AS n FROM sessions WHERE expires_at>?").bind(now).first(),
          db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='user'").first(),
          db.prepare("SELECT COUNT(*) AS n FROM posts").first()
        ]);
        return json({ok:true,activeSessions:sessions?.n||0,users:users?.n||0,posts:posts?.n||0,checkedAt:now});
      }

      if (url.pathname === "/api/health" && request.method === "GET")
        return json({ ok: true, service: "WBR API", mailConfigured: !!(env.GMAIL_USER && env.GMAIL_APP_PASSWORD) });

      if (url.pathname === "/api/register/request-code" && request.method === "POST") {
        const body = await request.json();
        const username = String(body.username || "").trim();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!/^[a-zA-Z0-9_]{3,24}$/.test(username) || username.toLowerCase() === "wbr") return error("Kullanıcı adı geçersiz veya rezerve edilmiş.");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return error("E-posta adresi geçersiz.");
        if (password.length < 10 || password.length > 128) return error("Şifre 10-128 karakter olmalı.");
        if (!await limited(db, "register:" + email, 5, 180)) return error("Çok fazla kayıt kodu isteği. 3 dakika sonra tekrar dene.", 429);
        const exists = await db.prepare("SELECT id FROM users WHERE email=? COLLATE NOCASE OR username=? COLLATE NOCASE LIMIT 1").bind(email, username).first();
        if (exists) return error("Bu kullanıcı adı veya e-posta zaten kayıtlı.", 409);
        const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = await makeHash(password, salt);
        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, "0");
        const expiresAt = Math.floor(Date.now() / 1000) + 300;
        const codeHash = await sha256(code + ":" + env.GMAIL_APP_PASSWORD);
        await db.prepare("INSERT INTO pending_registrations(email,username,password_hash,code_hash,expires_at,attempts,created_at) VALUES(?,?,?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET username=excluded.username,password_hash=excluded.password_hash,code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,created_at=excluded.created_at")
          .bind(email, username, passwordHash, codeHash, expiresAt, Math.floor(Date.now()/1000)).run();
        try {
          await sendWbrMail(env, {to:email,subject:"WBR hesap doğrulama kodun",text:"WBR hesabını oluşturmak için doğrulama kodun: "+code+"\n\nKod 5 dakika geçerlidir. Bu isteği sen yapmadıysan e-postayı yok say.",html:"<div style='font-family:Arial;background:#080808;color:#fff;padding:28px'><h2>WBR Hesap Doğrulama</h2><p>Hesabını oluşturmak için bu kodu gir:</p><strong style='font-size:32px;letter-spacing:8px'>"+code+"</strong><p>Kod 5 dakika geçerlidir.</p></div>"});
        } catch (mailError) {
          await db.prepare("DELETE FROM pending_registrations WHERE email=?").bind(email).run();
          throw mailError;
        }
        return json({ok:true,expiresIn:300,message:"Doğrulama kodu e-posta adresine gönderildi."});
      }

      if (url.pathname === "/api/register/verify-code" && request.method === "POST") {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const code = String(body.code || "").trim();
        if (!/^\d{6}$/.test(code)) return error("Altı haneli doğrulama kodunu gir.");
        const row = await db.prepare("SELECT * FROM pending_registrations WHERE email=?").bind(email).first();
        if (!row || row.expires_at < Math.floor(Date.now()/1000) || row.attempts >= 5) {
          await db.prepare("DELETE FROM pending_registrations WHERE email=?").bind(email).run();
          return error("Kodun süresi dolmuş. Yeniden kayıt kodu iste.", 401);
        }
        const expected = await sha256(code + ":" + env.GMAIL_APP_PASSWORD);
        if (expected !== row.code_hash) {
          await db.prepare("UPDATE pending_registrations SET attempts=attempts+1 WHERE email=?").bind(email).run();
          return error("Doğrulama kodu geçersiz.", 401);
        }
        const userId = id();
        try {
          await db.prepare("INSERT INTO users(id,username,email,password_hash,role,email_verified) VALUES(?,?,?,?,'user',1)")
            .bind(userId,row.username,email,row.password_hash).run();
        } catch { return error("Bu kullanıcı adı veya e-posta zaten kayıtlı.",409); }
        await db.prepare("DELETE FROM pending_registrations WHERE email=?").bind(email).run();
        const token = await createSession(db,userId);
        return json({ok:true,token,user:{id:userId,username:row.username,email,role:"user"},message:"E-posta doğrulandı, hesabın oluşturuldu."},201);
      }

      if (url.pathname === "/api/admin/request-code" && request.method === "POST") {
        const configuredRecipient = "tfyebirligiedittvshorts@gmail.com";
        if (!configuredRecipient || !env.GMAIL_USER || !env.GMAIL_APP_PASSWORD)
          return error("Yönetici e-posta sistemi yapılandırılmamış.", 503);
        if (!await limited(db, "admin-email-code", 4, 180))
          return error("Çok fazla kod isteği. 3 dakika sonra tekrar dene.", 429);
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
        if (!await limited(db, "admin-code-verify", 8, 180))
          return error("Çok fazla doğrulama denemesi. 3 dakika sonra tekrar dene.", 429);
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

      if (url.pathname === "/api/login/request-code" && request.method === "POST") {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const password = String(body.password || "");
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !password) return error("E-posta ve şifre gerekli.");
        if (!await limited(db, "login:" + email, 6, 180)) return error("Çok fazla giriş denemesi. 3 dakika sonra tekrar dene.",429);
        const user = await db.prepare("SELECT * FROM users WHERE email=? COLLATE NOCASE LIMIT 1").bind(email).first();
        if (!user) return error("Bu e-posta ile kayıtlı bir WBR hesabı bulunamadı. Önce Hesap Oluştur bölümünden kayıt ol.",404);
        if (user.role === "admin") return error("Yönetici hesabı bu giriş ekranından kullanılamaz. Kullanıcı alanına yalnızca WBR yaz.",403);
        if (!await checkHash(password,user.password_hash)) return error("Şifre hatalı. Tekrar kontrol et.",401);
        const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6,"0");
        const expiresAt = Math.floor(Date.now()/1000)+300;
        const codeHash = await sha256(code+":"+env.GMAIL_APP_PASSWORD);
        await db.prepare("INSERT INTO email_login_codes(email,user_id,code_hash,expires_at,attempts,created_at) VALUES(?,?,?,?,0,?) ON CONFLICT(email) DO UPDATE SET user_id=excluded.user_id,code_hash=excluded.code_hash,expires_at=excluded.expires_at,attempts=0,created_at=excluded.created_at")
          .bind(email,user.id,codeHash,expiresAt,Math.floor(Date.now()/1000)).run();
        try {
          await sendWbrMail(env,{to:email,subject:"WBR giriş doğrulama kodun",text:"WBR hesabına giriş kodun: "+code+"\n\nKod 5 dakika geçerlidir. Bu giriş sana ait değilse e-postayı yok say.",html:"<div style='font-family:Arial;background:#080808;color:#fff;padding:28px'><h2>WBR Giriş Doğrulaması</h2><p>Hesabına giriş yapmak için bu kodu gir:</p><strong style='font-size:32px;letter-spacing:8px'>"+code+"</strong><p>Kod 5 dakika geçerlidir.</p></div>"});
        } catch(mailError) { await db.prepare("DELETE FROM email_login_codes WHERE email=?").bind(email).run(); throw mailError; }
        return json({ok:true,expiresIn:300,message:"Giriş doğrulama kodu e-posta adresine gönderildi."});
      }

      if (url.pathname === "/api/login/verify-code" && request.method === "POST") {
        const body = await request.json();
        const email = String(body.email || "").trim().toLowerCase();
        const code = String(body.code || "").trim();
        if (!/^\d{6}$/.test(code)) return error("Altı haneli doğrulama kodunu gir.");
        const row = await db.prepare("SELECT * FROM email_login_codes WHERE email=?").bind(email).first();
        if (!row || row.expires_at < Math.floor(Date.now()/1000) || row.attempts >= 5) {
          await db.prepare("DELETE FROM email_login_codes WHERE email=?").bind(email).run();
          return error("Kodun süresi dolmuş. Yeniden giriş kodu iste.",401);
        }
        if (await sha256(code+":"+env.GMAIL_APP_PASSWORD) !== row.code_hash) {
          await db.prepare("UPDATE email_login_codes SET attempts=attempts+1 WHERE email=?").bind(email).run();
          return error("Doğrulama kodu geçersiz.",401);
        }
        await db.prepare("DELETE FROM email_login_codes WHERE email=?").bind(email).run();
        await db.prepare("UPDATE users SET email_verified=1 WHERE id=?").bind(row.user_id).run();
        const user = await db.prepare("SELECT id,username,email,role FROM users WHERE id=?").bind(row.user_id).first();
        if (!user) return error("Hesap bulunamadı.",404);
        const token = await createSession(db,user.id);
        return json({ok:true,token,user,message:"Giriş başarılı."});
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

      if (url.pathname === "/api/support" && request.method === "POST") {
        const user = await getUser(request,db);
        if (!user) return error("Destek talebi göndermek için giriş yapmalısın.",401);
        const body = await request.json();
        const topic = String(body.topic||"Genel destek").slice(0,80);
        const subject = String(body.subject||"Destek talebi").trim().slice(0,160);
        const message = String(body.message||"").trim().slice(0,5000);
        if (message.length < 10) return error("Lütfen en az 10 karakterlik bir açıklama yaz.");
        const contactEmail = String(user.email || body.email || (user.role === "admin" ? env.WBR_ADMIN_EMAIL : "") || "").trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(contactEmail))
          return error("Destek yanıtı için geçerli bir e-posta adresi gerekli.");
        const ticketId=id();
        await db.prepare("INSERT INTO support_tickets(id,user_id,email,username,topic,subject,message) VALUES(?,?,?,?,?,?,?)")
          .bind(ticketId,user.id,contactEmail,user.username,topic,subject,message).run();
        return json({ok:true,id:ticketId,message:"Destek talebin oluşturuldu."},201);
      }

      if (url.pathname === "/api/admin/users" && request.method === "GET") {
        const admin=await getUser(request,db);if(admin?.role!=="admin")return error("Yönetici yetkisi gerekli.",403);
        const rows=await db.prepare("SELECT id,username,email,role,email_verified,created_at FROM users ORDER BY rowid DESC LIMIT 500").all();
        return json({ok:true,users:rows.results||[]});
      }

      if (url.pathname === "/api/admin/support" && request.method === "GET") {
        const admin=await getUser(request,db);if(admin?.role!=="admin")return error("Yönetici yetkisi gerekli.",403);
        const rows=await db.prepare("SELECT * FROM support_tickets ORDER BY CASE status WHEN 'open' THEN 0 ELSE 1 END,created_at DESC LIMIT 300").all();
        return json({ok:true,tickets:rows.results||[]});
      }

      if (url.pathname === "/api/admin/support/reply" && request.method === "POST") {
        const admin=await getUser(request,db);
        if(admin?.role!=="admin") return error("Yönetici yetkisi gerekli.",403);
        const body=await request.json();
        const ticketId=String(body.id||"").trim();
        const message=String(body.message||"").trim().slice(0,5000);
        if(message.length<3) return error("Yanıt en az 3 karakter olmalı.");
        const ticket=await db.prepare("SELECT id,email,username,subject FROM support_tickets WHERE id=?").bind(ticketId).first();
        if(!ticket) return error("Destek talebi bulunamadı.",404);
        if(!ticket.email) return error("Bu talepte yanıt e-postası bulunmuyor.",400);
        await db.prepare("CREATE TABLE IF NOT EXISTS support_ticket_replies (id TEXT PRIMARY KEY, ticket_id TEXT NOT NULL, admin_id TEXT NOT NULL, message TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
        const replyId=id();
        await db.prepare("INSERT INTO support_ticket_replies(id,ticket_id,admin_id,message) VALUES(?,?,?,?)").bind(replyId,ticketId,admin.id,message).run();
        const esc=v=>String(v||"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
        const safeMessage=esc(message).replace(/\n/g,"<br>");
        try {
          await sendWbrMail(env,{to:ticket.email,subject:"WBR destek yanıtı: "+String(ticket.subject||"Destek talebi"),text:"Merhaba "+(ticket.username||"")+"\n\nDestek talebine WBR ekibi yanıt verdi:\n\n"+message+"\n\nTalep numarası: "+ticketId,html:"<div style='font-family:Arial;background:#080808;color:#fff;padding:28px'><h2>WBR Destek Merkezi</h2><p>Merhaba "+esc(ticket.username||"WBR kullanıcısı")+",</p><p><b>"+esc(ticket.subject)+"</b> başlıklı destek talebine yanıt verildi:</p><div style='padding:16px;background:#171717;border-radius:10px;line-height:1.6'>"+safeMessage+"</div><p style='color:#aaa'>Talep numarası: "+ticketId+"</p></div>"});
        } catch(mailError) {
          return error("Yanıt kaydedildi ancak e-posta gönderilemedi: "+String(mailError.message||mailError).slice(0,180),502);
        }
        await db.prepare("UPDATE support_tickets SET status='in_progress',updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(ticketId).run();
        return json({ok:true,message:"Yanıt e-posta ile gönderildi."});
      }

      if (url.pathname === "/api/admin/support/status" && request.method === "POST") {
        const admin=await getUser(request,db);if(admin?.role!=="admin")return error("Yönetici yetkisi gerekli.",403);
        const body=await request.json();const status=String(body.status||"");
        if(!["open","in_progress","closed"].includes(status))return error("Destek durumu geçersiz.");
        await db.prepare("UPDATE support_tickets SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(status,String(body.id||"")).run();
        return json({ok:true});
      }

      if (url.pathname === "/api/admin/announcements" && request.method === "POST") {
        const admin=await getUser(request,db);if(admin?.role!=="admin")return error("Yönetici yetkisi gerekli.",403);
        const body=await request.json();
        const title=String(body.title||"").trim().slice(0,140),message=String(body.message||"").trim().slice(0,12000);
        if(!title||message.length<3)return error("Duyuru başlığı ve mesajı gerekli.");
        const recipients=await db.prepare("SELECT email FROM users WHERE role='user' AND email_verified=1 AND email IS NOT NULL ORDER BY rowid LIMIT 300").all();
        const list=recipients.results||[];
        if(!list.length)return error("Duyuru gönderilecek doğrulanmış kullanıcı e-postası bulunamadı.",404);
        let sent=0,failed=0;
        for(const row of list){try{await sendWbrMail(env,{to:row.email,subject:"WBR Duyuru: "+title,text:message,html:"<div style='font-family:Arial;background:#080808;color:#fff;padding:28px'><h2>WBR Duyurusu</h2><h3>"+title.replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]))+"</h3><p>"+message.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/\n/g,"<br>")+"</p></div>"});sent++;}catch{failed++;}}
        const postId=id();
        await db.prepare("INSERT INTO posts(id,type,title,body,status,created_by) VALUES(?,'promo',?,?,'published',?)").bind(postId,title,message,admin.id).run();
        return json({ok:true,sent,failed,total:list.length,message:"Duyuru işlemi tamamlandı."});
      }

      if (url.pathname === "/api/admin/overview" && request.method === "GET") {
        const admin=await getUser(request,db);if(admin?.role!=="admin")return error("Yönetici yetkisi gerekli.",403);
        const users=await db.prepare("SELECT COUNT(*) AS n FROM users WHERE role='user'").first();
        const tickets=await db.prepare("SELECT COUNT(*) AS n FROM support_tickets WHERE status='open'").first();
        const posts=await db.prepare("SELECT COUNT(*) AS n FROM posts").first();
        return json({ok:true,stats:{users:users?.n||0,openTickets:tickets?.n||0,posts:posts?.n||0}});
      }

      return error("Endpoint bulunamadı.", 404);
    } catch (err) {
      // Never expose credentials or raw SMTP protocol data to the browser.
      return error(err instanceof Error ? err.message : "Sunucu hatası.", 500);
    }
  }
};
