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
      // ===== admin page (/admin): checked with the ADMIN_KEY secret =====
      if (req.method === "GET" && (pathname === "/api/admin" || pathname === "/api/admin-roblox")) {
        const sent = req.headers.get("x-admin-key") || "";
        if (!env.ADMIN_KEY || sent.length !== env.ADMIN_KEY.length || sent !== env.ADMIN_KEY) return json({ error: "Wrong key" }, 401);
        if (pathname === "/api/admin") {
          const { results } = await env.DB.prepare("SELECT username, created_at, plays, best, last_played FROM users ORDER BY id DESC LIMIT 500").all();
          return json(results);
        }
        const { results } = await env.DB.prepare("SELECT user_id, name, first_seen, last_seen, sessions, stats FROM roblox_players ORDER BY last_seen DESC LIMIT 500").all();
        return json(results);
      }

      // ===== admin edit: changes only the keys sent, keeps the rest of the player's stats =====
      if (req.method === "POST" && pathname === "/api/admin-roblox-edit") {
        const sent = req.headers.get("x-admin-key") || "";
        if (!env.ADMIN_KEY || sent.length !== env.ADMIN_KEY.length || sent !== env.ADMIN_KEY) return json({ error: "Wrong key" }, 401);
        const { userId, set } = await req.json();
        if (!Number.isSafeInteger(userId) || !set || typeof set !== "object" || Array.isArray(set)) return json({ error: "Bad data" }, 400);
        const row = await env.DB.prepare("SELECT stats FROM roblox_players WHERE user_id=?").bind(userId).first();
        if (!row) return json({ error: "Player not found" }, 404);
        let stats = {};
        try { stats = JSON.parse(row.stats || "{}"); } catch {}
        if (Array.isArray(stats) || typeof stats !== "object" || !stats) stats = {};
        for (const [k, v] of Object.entries(set)) {
          if (k.length === 0 || k.length > 50) return json({ error: "Bad key: " + k }, 400);
          if (!(typeof v === "number" && Number.isFinite(v)) && typeof v !== "string" && typeof v !== "boolean") return json({ error: "Bad value for " + k }, 400);
          if (typeof v === "string" && v.length > 100) return json({ error: "Value too long for " + k }, 400);
          stats[k] = v;
        }
        await env.DB.prepare("UPDATE roblox_players SET stats=? WHERE user_id=?").bind(JSON.stringify(stats), userId).run();
        return json({ ok: true, stats });
      }

      // ===== public leaderboard for the homepage =====
      if (req.method === "GET" && pathname === "/api/roblox") {
        const { results } = await env.DB.prepare("SELECT name, stats FROM roblox_players").all();
        return json(results.map(r => {
          const s = JSON.parse(r.stats || "{}");
          return { name: r.name, stats: { wawart: s.wawart, Level: s.Level } };
        }));
      }

      // ===== Roblox game server (checked with GAME_KEY, not a login) =====
      if (pathname === "/api/load" || pathname === "/api/track") {
        if (!env.GAME_KEY || req.headers.get("x-game-key") !== env.GAME_KEY) return json({ error: "Bad game key" }, 401);

        if (req.method === "GET" && pathname === "/api/load") {
          const ids = (new URL(req.url).searchParams.get("ids") || "").split(",").map(Number).filter(Number.isSafeInteger).filter(n => n > 0).slice(0, 100);
          const out = {};
          if (ids.length) {
            const { results } = await env.DB.prepare(`SELECT user_id, stats FROM roblox_players WHERE user_id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all();
            for (const r of results) out[r.user_id] = JSON.parse(r.stats || "{}");
          }
          return json(out);
        }

        if (req.method === "POST" && pathname === "/api/track") {
          const { userId, name, stats } = await req.json();
          if (!Number.isSafeInteger(userId) || typeof name !== "string" || !stats || typeof stats !== "object")
            return json({ error: "Bad data" }, 400);
          await env.DB.prepare("INSERT INTO roblox_players (user_id,name,first_seen,last_seen,sessions,stats) VALUES (?,?,datetime('now'),datetime('now'),0,?) ON CONFLICT(user_id) DO UPDATE SET name=excluded.name, last_seen=excluded.last_seen, stats=excluded.stats")
            .bind(userId, name, JSON.stringify(stats)).run();
          return json({ ok: true });
        }
      }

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
        return json({ token, username: user.username });
      }

      const me = await authUser(req, env);
      if (!me) return json({ error: "Not logged in" }, 401);

      if (req.method === "GET" && pathname === "/api/me") {
        return json({ username: me.username });
      }

      if (req.method === "POST" && pathname === "/api/logout") {
        const t = (req.headers.get("authorization") || "").replace("Bearer ", "");
        await env.DB.prepare("DELETE FROM sessions WHERE token=?").bind(t).run();
        return json({ ok: true });
      }

      return json({ error: "Not found" }, 404);
    } catch (e) {
      console.error(e);
      return json({ error: "Server error" }, 500);
    }
  }
};
