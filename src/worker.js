const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
const rand = n => hex(crypto.getRandomValues(new Uint8Array(n)));
async function hashPw(pw, salt) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: new TextEncoder().encode(salt), iterations: 100000 }, key, 256);
  return hex(bits);
}
const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { "content-type": "application/json" } });

async function authUser(req, env) {
  const t = (req.headers.get("authorization") || "").replace("Bearer ", "");
  if (!t) return null;
  return await env.DB.prepare("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?").bind(t).first();
}

export default {
  async fetch(req, env) {
    const { pathname } = new URL(req.url);
    if (!pathname.startsWith("/api/")) return env.ASSETS.fetch(req);
    try {
      if (req.method === "POST" && (pathname === "/api/signup" || pathname === "/api/login")) {
        const { username, password } = await req.json();
        if (!username || !password || username.length < 3 || username.length > 20 || password.length < 6)
          return json({ error: "Username 3-20 chars, password 6+ chars" }, 400);
        let user;
        if (pathname === "/api/signup") {
          const salt = rand(16);
          const hash = await hashPw(password, salt);
          try {
            await env.DB.prepare("INSERT INTO users (username,hash,salt) VALUES (?,?,?)").bind(username, hash, salt).run();
          } catch { return json({ error: "Username taken" }, 409); }
          user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
        } else {
          user = await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
          if (!user || (await hashPw(password, user.salt)) !== user.hash) return json({ error: "Wrong username or password" }, 401);
        }
        const token
