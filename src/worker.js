const enc = new TextEncoder();
const MAX = 95 * 1024 * 1024;
const DAY = 7 * 24 * 3600;
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function json(o, status = 200, headers = {}) {
  return new Response(JSON.stringify(o), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...headers },
  });
}

async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const s = await crypto.subtle.sign("HMAC", k, enc.encode(msg));
  return [...new Uint8Array(s)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function eq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}

async function authed(req, env) {
  if (!env.EDITOR_PASSWORD) return false;
  const m = (req.headers.get("cookie") || "").match(/(?:^|; )dv=(\d+)\.([0-9a-f]{64})/);
  if (!m || +m[1] < Date.now() / 1000) return false;
  return eq(m[2], await hmac(env.EDITOR_PASSWORD, "s" + m[1]));
}

async function login(req, env) {
  if (!env.EDITOR_PASSWORD) return json({ error: "EDITOR_PASSWORD secret is not set" }, 503);
  let b;
  try { b = await req.json(); } catch { return json({ error: "bad request" }, 400); }
  const ok = eq(await hmac("login", String(b.password || "")), await hmac("login", env.EDITOR_PASSWORD));
  if (!ok) {
    await new Promise((r) => setTimeout(r, 600));
    return json({ error: "wrong password" }, 401);
  }
  const exp = Math.floor(Date.now() / 1000) + DAY;
  const sig = await hmac(env.EDITOR_PASSWORD, "s" + exp);
  return json({ ok: true }, 200, {
    "set-cookie": `dv=${exp}.${sig}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${DAY}`,
  });
}

async function getState(env) {
  const o = await env.CLIPS.get("state.json");
  if (!o) {
    const updated = new Date().toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric" });
    return { updated, work: [], archive: [] };
  }
  return await o.json();
}

function clean(b) {
  if (!b || !Array.isArray(b.work) || !Array.isArray(b.archive)) return null;
  const work = b.work.slice(0, 60).map((c) => (c && ID.test(c.id) ? { id: c.id } : null));
  const archive = b.archive.slice(0, 300).map((c) => (c && ID.test(c.id) ? { id: c.id, month: String(c.month || "").slice(0, 24) } : null));
  if (work.includes(null) || archive.includes(null)) return null;
  return { updated: String(b.updated || "").slice(0, 40), work, archive };
}

async function clip(req, env, id) {
  if (!ID.test(id)) return new Response("Not found", { status: 404 });
  const o = await env.CLIPS.get("clips/" + id, { range: req.headers, onlyIf: req.headers });
  if (!o) return new Response("Not found", { status: 404 });
  const h = new Headers();
  o.writeHttpMetadata(h);
  h.set("etag", o.httpEtag);
  h.set("accept-ranges", "bytes");
  h.set("cache-control", "public, max-age=31536000, immutable");
  if (!("body" in o)) return new Response(null, { status: 304, headers: h });
  let status = 200;
  if (o.range) {
    const r = o.range;
    const off = r.offset !== undefined ? r.offset : o.size - r.suffix;
    const len = r.length !== undefined ? r.length : o.size - off;
    h.set("content-range", `bytes ${off}-${off + len - 1}/${o.size}`);
    h.set("content-length", String(len));
    status = 206;
  } else {
    h.set("content-length", String(o.size));
  }
  return new Response(o.body, { status, headers: h });
}

export default {
  async fetch(req, env) {
    const p = new URL(req.url).pathname;
    const m = req.method;

    if (p === "/api/state" && m === "GET") return json(await getState(env));
    if (p === "/api/session") return json({ editor: await authed(req, env) });
    if (p === "/api/login" && m === "POST") return login(req, env);
    if (p === "/api/logout" && m === "POST")
      return json({ ok: true }, 200, { "set-cookie": "dv=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
    if (p.startsWith("/clips/") && m === "GET") return clip(req, env, p.slice(7));
    if (p.startsWith("/posters/") && m === "GET") {
      const id = p.slice(9);
      if (!ID.test(id)) return new Response("Not found", { status: 404 });
      const o = await env.CLIPS.get("posters/" + id);
      if (!o) return new Response("Not found", { status: 404 });
      return new Response(o.body, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=31536000, immutable" } });
    }

    if (p.startsWith("/api/")) {
      if (!(await authed(req, env))) return json({ error: "sign in required" }, 401);

      if (p === "/api/state" && m === "PUT") {
        let b;
        try { b = await req.json(); } catch { return json({ error: "bad request" }, 400); }
        const s = clean(b);
        if (!s) return json({ error: "invalid state" }, 400);
        await env.CLIPS.put("state.json", JSON.stringify(s), { httpMetadata: { contentType: "application/json" } });
        return json({ ok: true });
      }

      if (p === "/api/upload" && m === "POST") {
        const len = +req.headers.get("content-length") || 0;
        const type = req.headers.get("content-type") || "";
        if (!len || len > MAX) return json({ error: "file must be under 95 MB" }, 413);
        if (!type.startsWith("video/")) return json({ error: "videos only" }, 415);
        const id = crypto.randomUUID();
        await env.CLIPS.put("clips/" + id, req.body, { httpMetadata: { contentType: type } });
        return json({ id });
      }

      if (p.startsWith("/api/poster/") && m === "PUT") {
        const id = p.slice(12);
        const len = +req.headers.get("content-length") || 0;
        if (!ID.test(id)) return json({ error: "bad id" }, 400);
        if (!len || len > 3 * 1024 * 1024) return json({ error: "image must be under 3 MB" }, 413);
        await env.CLIPS.put("posters/" + id, req.body, { httpMetadata: { contentType: "image/jpeg" } });
        return json({ ok: true });
      }

      if (p === "/api/mp/start" && m === "POST") {
        let b;
        try { b = await req.json(); } catch { b = {}; }
        const type = String(b.type || "");
        if (!type.startsWith("video/")) return json({ error: "videos only" }, 415);
        const id = crypto.randomUUID();
        const mp = await env.CLIPS.createMultipartUpload("clips/" + id, { httpMetadata: { contentType: type } });
        return json({ id, uploadId: mp.uploadId });
      }

      if (p === "/api/mp/part" && m === "PUT") {
        const q = new URL(req.url).searchParams;
        const id = q.get("id"), u = q.get("u"), n = +q.get("n");
        const len = +req.headers.get("content-length") || 0;
        if (!ID.test(id || "") || !u || !Number.isInteger(n) || n < 1 || n > 10000) return json({ error: "bad request" }, 400);
        if (!len || len > MAX) return json({ error: "part too large" }, 413);
        const mp = env.CLIPS.resumeMultipartUpload("clips/" + id, u);
        const part = await mp.uploadPart(n, req.body);
        return json({ partNumber: part.partNumber, etag: part.etag });
      }

      if (p === "/api/mp/finish" && m === "POST") {
        let b;
        try { b = await req.json(); } catch { return json({ error: "bad request" }, 400); }
        const ok = b && ID.test(b.id || "") && typeof b.uploadId === "string" && Array.isArray(b.parts) && b.parts.length > 0 && b.parts.length <= 10000 &&
          b.parts.every((x) => x && Number.isInteger(x.partNumber) && typeof x.etag === "string");
        if (!ok) return json({ error: "bad request" }, 400);
        const mp = env.CLIPS.resumeMultipartUpload("clips/" + b.id, b.uploadId);
        await mp.complete(b.parts.map((x) => ({ partNumber: x.partNumber, etag: x.etag })));
        return json({ id: b.id });
      }

      if (p === "/api/mp/abort" && m === "POST") {
        let b;
        try { b = await req.json(); } catch { return json({ error: "bad request" }, 400); }
        if (!ID.test(b.id || "") || typeof b.uploadId !== "string") return json({ error: "bad request" }, 400);
        try { await env.CLIPS.resumeMultipartUpload("clips/" + b.id, b.uploadId).abort(); } catch {}
        return json({ ok: true });
      }

      if (p.startsWith("/api/clip/") && m === "DELETE") {
        const id = p.slice(10);
        if (!ID.test(id)) return json({ error: "bad id" }, 400);
        await env.CLIPS.delete(["clips/" + id, "posters/" + id]);
        return json({ ok: true });
      }
      return json({ error: "not found" }, 404);
    }

    return env.ASSETS.fetch(req);
  },
};
