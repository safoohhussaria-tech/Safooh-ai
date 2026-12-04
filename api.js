import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

// Change MODEL to switch the AI model (e.g. a cheaper one like "claude-haiku-5-5").
const MODEL = "claude-sonnet-5-5";
const SYSTEM =
  "You are Safooh (صفوح), a friendly, clever AI assistant who can help with anything. " +
  "Always reply in the language the user writes in (Arabic or English). Be clear, warm and concise.";

const SECRET = process.env.SESSION_SECRET;
const KEY = process.env.ANTHROPIC_API_KEY;

const json = (o, s = 200) =>
  new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json" } });
const mac = (p) => crypto.createHmac("sha256", SECRET).update(p).digest("base64url");
const sign = (email) => {
  const p = Buffer.from(JSON.stringify({ e: email, x: Date.now() + 30 * 864e5 })).toString("base64url");
  return p + "." + mac(p);
};
const verify = (t) => {
  try {
    const [p, s] = t.split(".");
    const m = mac(p);
    if (s.length !== m.length || !crypto.timingSafeEqual(Buffer.from(s), Buffer.from(m))) return null;
    const d = JSON.parse(Buffer.from(p, "base64url"));
    return d.x > Date.now() ? d.e : null;
  } catch {
    return null;
  }
};
const hash = (pw, salt) => crypto.scryptSync(pw, salt, 64).toString("hex");
const keyOf = (email) => crypto.createHash("sha256").update(email).digest("hex");

export default async (req) => {
  if (!SECRET || !KEY) return json({ error: "setup" }, 500);
  const path = new URL(req.url).pathname.replace(/^\/api/, "");
  const users = getStore("users");
  const chats = getStore("chats");

  try {
    if (path === "/signup" && req.method === "POST") {
      const b = await req.json();
      const email = String(b.email || "").trim().toLowerCase();
      const name = String(b.name || "").trim().slice(0, 60);
      const pass = String(b.pass || "");
      if (!/^\S+@\S+\.\S+$/.test(email) || !name || pass.length < 6 || pass.length > 200)
        return json({ error: "invalid" }, 400);
      if (await users.get(keyOf(email), { type: "json" })) return json({ error: "exists" }, 409);
      const salt = crypto.randomBytes(16).toString("hex");
      await users.setJSON(keyOf(email), { name, salt, h: hash(pass, salt) });
      return json({ email, name, token: sign(email) });
    }

    if (path === "/login" && req.method === "POST") {
      const b = await req.json();
      const email = String(b.email || "").trim().toLowerCase();
      const u = await users.get(keyOf(email), { type: "json" });
      const h = u ? hash(String(b.pass || ""), u.salt) : "";
      if (!u || !crypto.timingSafeEqual(Buffer.from(h), Buffer.from(u.h))) return json({ error: "bad" }, 401);
      return json({ email, name: u.name, token: sign(email) });
    }

    // Everything below needs a valid login
    const auth = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
    const email = verify(auth);
    if (!email) return json({ error: "auth" }, 401);

    if (path === "/chats" && req.method === "GET") {
      return json({ chats: (await chats.get(keyOf(email), { type: "json" })) || [] });
    }

    if (path === "/chats" && req.method === "PUT") {
      const b = await req.json();
      if (!Array.isArray(b.chats) || JSON.stringify(b.chats).length > 3e6) return json({ error: "invalid" }, 400);
      await chats.setJSON(keyOf(email), b.chats.slice(0, 200));
      return json({ ok: true });
    }

    if (path === "/chat" && req.method === "POST") {
      const b = await req.json();
      let msgs = (Array.isArray(b.messages) ? b.messages : [])
        .filter((m) => (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
        .map((m) => ({ role: m.role, content: m.content.slice(0, 8000) }))
        .slice(-20);
      // Anthropic needs: starts with user, roles alternate
      while (msgs.length && msgs[0].role !== "user") msgs.shift();
      msgs = msgs.reduce((a, m) => {
        const last = a[a.length - 1];
        if (last && last.role === m.role) last.content += "\n" + m.content;
        else a.push({ ...m });
        return a;
      }, []);
      if (!msgs.length) return json({ error: "invalid" }, 400);

      const r = await fetch("https://api.anthropic.com/v1/messages", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-api-key": KEY, "anthropic-version": "2023-06-01" },
        body: JSON.stringify({ model: MODEL, max_tokens: 1024, system: SYSTEM, messages: msgs }),
      });
      if (!r.ok) return json({ error: "ai" }, 502);
      const d = await r.json();
      return json({ reply: (d.content || []).map((c) => c.text || "").join("") });
    }

    return json({ error: "notfound" }, 404);
  } catch (e) {
    return json({ error: "server" }, 500);
  }
};

export const config = { path: "/api/*" };
