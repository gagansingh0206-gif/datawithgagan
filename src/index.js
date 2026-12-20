// datawithgagan: serves the website, and keeps /admin behind a password.
// The password is NOT in this file. It lives in Cloudflare as the secret ADMIN_PASSWORD.

const USER = "gagan";

async function same(a, b) {
  // compare two strings without leaking timing
  const enc = new TextEncoder();
  const [x, y] = await Promise.all([crypto.subtle.digest("SHA-256", enc.encode(a)), crypto.subtle.digest("SHA-256", enc.encode(b))]);
  const A = new Uint8Array(x), B = new Uint8Array(y);
  let diff = 0;
  for (let i = 0; i < A.length; i++) diff |= A[i] ^ B[i];
  return diff === 0;
}

function locked() {
  return new Response("This area is private.", {
    status: 401,
    headers: { "WWW-Authenticate": 'Basic realm="Studio", charset="UTF-8"', "Cache-Control": "no-store", "X-Robots-Tag": "noindex" },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const isAdmin = url.pathname === "/admin" || url.pathname.startsWith("/admin/");
    if (!isAdmin) return env.ASSETS.fetch(request);

    const pass = env.ADMIN_PASSWORD;
    if (!pass) return locked();                       // no password set yet → stay locked
    const auth = request.headers.get("Authorization") || "";
    if (!auth.startsWith("Basic ")) return locked();
    let user = "", given = "";
    try { const raw = atob(auth.slice(6)); const i = raw.indexOf(":"); user = raw.slice(0, i); given = raw.slice(i + 1); } catch (e) { return locked(); }
    if (user !== USER || !(await same(given, pass))) return locked();

    const res = await env.ASSETS.fetch(request);
    const out = new Response(res.body, res);
    out.headers.set("Cache-Control", "no-store");
    out.headers.set("X-Robots-Tag", "noindex");
    return out;
  },
};
