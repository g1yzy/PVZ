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
        const token = rand(32);
        await env.DB.prepare("INSERT INTO sessions (token,user_id) VALUES (?,?)").bind(token, user.id).run();
        return json({ token, username: user.username, best: user.best, plays: user.plays });
      }
      if (pathname === "/api/me") {
        const u = await authUser(req, env);
        return u ? json({ username: u.username, best: u.best, plays: u.plays }) : json({ error: "Not logged in" }, 401);
      }
      if (req.method === "POST" && pathname === "/api/save") {
        const u = await authUser(req, env);
        if (!u) return json({ error: "Not logged in" }, 401);
        const score = Math.max(0, Math.min(100000, parseInt((await req.json()).score) || 0));
        await env.DB.prepare("UPDATE users SET plays=plays+1, best=MAX(best,?), last_played=CURRENT_TIMESTAMP WHERE id=?").bind(score, u.id).run();
        const n = await env.DB.prepare("SELECT best,plays FROM users WHERE id=?").bind(u.id).first();
        return json(n);
      }
      if (pathname === "/api/leaderboard") {
        const r = await env.DB.prepare("SELECT username,best FROM users WHERE plays>0 ORDER BY best DESC LIMIT 10").all();
        return json(r.results);
      }
      if (req.method === "POST" && pathname === "/api/track") {
        if (!env.GAME_KEY || req.headers.get("x-game-key") !== env.GAME_KEY) return json({ error: "Forbidden" }, 403);
        const b = await req.json();
        const uid = parseInt(b.userId); if (!uid) return json({ error: "Bad data" }, 400);
        const name = String(b.name || "?").slice(0, 40);
        const stats = JSON.stringify(b.stats || {}).slice(0, 2000);
        await env.DB.prepare(
          "INSERT INTO roblox_players (user_id,name,stats) VALUES (?,?,?) " +
          "ON CONFLICT(user_id) DO UPDATE SET name=excluded.name, stats=excluded.stats, " +
          "sessions=sessions+CASE WHEN last_seen < datetime('now','-30 minutes') THEN 1 ELSE 0 END, " +
          "last_seen=CURRENT_TIMESTAMP"
        ).bind(uid, name, stats).run();
        return json({ ok: true });
      }
      if (pathname === "/api/roblox") {
        const r = await env.DB.prepare("SELECT name,stats FROM roblox_players ORDER BY last_seen DESC LIMIT 500").all();
        return json(r.results.map(p => {
          let s = {};
          try { s = JSON.parse(p.stats); } catch {}
          return { name: p.name, stats: s };
        }));
      }
      if (pathname === "/api/admin" || pathname === "/api/admin-roblox") {
        if (!env.ADMIN_KEY || req.headers.get("x-admin-key") !== env.ADMIN_KEY) return json({ error: "Forbidden" }, 403);
        const q = pathname === "/api/admin"
          ? "SELECT username,created_at,plays,best,last_played FROM users ORDER BY created_at DESC LIMIT 200"
          : "SELECT name,stats,first_seen,last_seen,sessions FROM roblox_players ORDER BY last_seen DESC LIMIT 200";
        return json((await env.DB.prepare(q).all()).results);
      }
      return json({ error: "Not found" }, 404);
    } catch (e) {
      return json({ error: "Server error" }, 500);
    }
  }
};
