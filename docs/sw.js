// Decrypts the site's files on the fly. The key (never the password) lives in IndexedDB after a correct password.
// Files are stored as docs/_enc/<sha256(path relative to the site root)>.bin = 12-byte IV + AES-GCM ciphertext.
const BASE = new URL("./", self.location).pathname; // e.g. /partners-lab-concepts/
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript", css: "text/css", woff2: "font/woff2", woff: "font/woff",
  json: "application/json", txt: "text/x-component", svg: "image/svg+xml", png: "image/png", ico: "image/x-icon", map: "application/json" };

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));

const getKey = () => new Promise((res) => {
  const open = indexedDB.open("lab-gate", 1);
  open.onupgradeneeded = () => open.result.createObjectStore("k");
  open.onerror = () => res(null);
  open.onsuccess = () => {
    const r = open.result.transaction("k").objectStore("k").get("key");
    r.onsuccess = () => res(r.result || null);
    r.onerror = () => res(null);
  };
});

const sha = async (s) => [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))].map((b) => b.toString(16).padStart(2, "0")).join("");

async function relPath(url) {
  let rel = decodeURIComponent(url.pathname.slice(BASE.length));
  if (rel === "" || rel.endsWith("/")) rel += "index.html";
  else if (!/\.[a-z0-9]+$/i.test(rel.split("/").pop())) rel += "/index.html";
  return rel;
}

const clearKey = () => new Promise((res) => {
  const open = indexedDB.open("lab-gate", 1);
  open.onupgradeneeded = () => open.result.createObjectStore("k");
  open.onerror = () => res();
  open.onsuccess = () => {
    const t = open.result.transaction("k", "readwrite");
    t.objectStore("k").delete("key");
    t.oncomplete = t.onerror = () => res();
  };
});

async function decrypt(key, res, ext, status) {
  try {
    const buf = new Uint8Array(await res.arrayBuffer());
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: buf.slice(0, 12) }, key, buf.slice(12));
    return new Response(plain, { status, headers: { "content-type": TYPES[ext] || "application/octet-stream", "cache-control": "no-store" } });
  } catch {
    return null;
  }
}

// If the stored key no longer fits (the site was republished with a new passphrase) or the site is gone (expired),
// forget the key and fall back to the network, so the visitor sees the password box or the "expired" page.
async function lockedOut(req) {
  await clearKey();
  const url = new URL(req.url);
  if (req.mode === "navigate" && url.pathname !== BASE) return Response.redirect(BASE, 302);
  return fetch(req);
}

async function serve(req) {
  const url = new URL(req.url);
  const key = await getKey();
  if (!key) { // not unlocked: send any page request to the unlock page
    if (req.mode === "navigate" && url.pathname !== BASE) return Response.redirect(BASE, 302);
    return fetch(req);
  }
  const rel = await relPath(url);
  const res = await fetch(`${BASE}_enc/${await sha(rel)}.bin`, { cache: "no-cache" });
  if (res.ok) return (await decrypt(key, res, rel.split(".").pop().toLowerCase(), 200)) || lockedOut(req);
  const nf = await fetch(`${BASE}_enc/${await sha("404.html")}.bin`, { cache: "no-cache" });
  if (!nf.ok) return lockedOut(req);
  return (await decrypt(key, nf, "html", 404)) || lockedOut(req);
}

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(BASE)) return;
  const rest = url.pathname.slice(BASE.length);
  if (rest.startsWith("_enc/") || rest === "sw.js" || e.request.method !== "GET") return;
  e.respondWith(serve(e.request));
});
