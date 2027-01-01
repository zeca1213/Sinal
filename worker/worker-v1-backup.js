// Sinal sync — Cloudflare Worker (KV binding: SINAL_KV)
// API igual à do servidor de teste. Guarda tudo cifrado pelo cliente.

const ITER = 100000;
const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-headers': 'content-type,authorization',
  'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS'
};
const json = (code, obj) => new Response(JSON.stringify(obj), {
  status: code, headers: { 'content-type': 'application/json', ...CORS }
});

function b64(buf) { return btoa(String.fromCharCode(...new Uint8Array(buf))); }
function rand(n = 32) {
  const a = crypto.getRandomValues(new Uint8Array(n));
  return b64(a).replace(/[+/=]/g, '').slice(0, n);
}
function short() { return String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0'); }

async function pbkdf2(pass, salt) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: Uint8Array.from(atob(salt), c => c.charCodeAt(0)), iterations: ITER, hash: 'SHA-256' },
    key, 256);
  return b64(bits);
}
const newSalt = () => b64(crypto.getRandomValues(new Uint8Array(16)));

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const KV = env.SINAL_KV;
    let body = {};
    if (req.method === 'POST' || req.method === 'PUT') {
      try { body = await req.json(); } catch (e) { body = {}; }
    }
    const token = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
    const sess = token ? await KV.get('tok:' + token, 'json') : null;
    const auth = sess ? { token, ...sess } : null;

    try {
      if (p === '/api/signup' && req.method === 'POST') {
        const u = String(body.email || '').toLowerCase().trim();
        if (!/^[^@\s]{1,64}@[^@\s]{1,}\.[a-z]{2,}$/.test(u)) return json(400, { error: 'email_invalido' });
        if (String(body.p || '').length < 6) return json(400, { error: 'senha_curta' });
        if (await KV.get('user:' + u)) return json(409, { error: 'usuario_existe' });
        const salt = newSalt();
        const user = { salt, hash: await pbkdf2(String(body.p), salt), created: Date.now() };
        await KV.put('user:' + u, JSON.stringify(user));
        const t = rand(40), dev = rand(12);
        await KV.put('tok:' + t, JSON.stringify({ u, dev, name: String(body.device || 'aparelho'), created: Date.now() }));
        return json(200, { token: t, user: u, device: dev });
      }
      if (p === '/api/login' && req.method === 'POST') {
        const u = String(body.email || '').toLowerCase().trim();
        const usr = await KV.get('user:' + u, 'json');
        if (!usr) return json(401, { error: 'nao_encontrado' });
        if (await pbkdf2(String(body.p || ''), usr.salt) !== usr.hash) return json(401, { error: 'senha_errada' });
        const t = rand(40), dev = rand(12);
        await KV.put('tok:' + t, JSON.stringify({ u, dev, name: String(body.device || 'aparelho'), created: Date.now() }));
        return json(200, { token: t, user: u, device: dev });
      }
      if ((p === '/api/pair/new' || p === '/api/list/new') && req.method === 'POST') {
        const pt = rand(32), sc = short();
        await KV.put('pair:' + pt, JSON.stringify({ short: sc, kind: p.includes('list') ? 'list' : 'account', exp: Date.now() + 600000 }), { expirationTtl: 900 });
        return json(200, { pairToken: pt, short: sc });
      }
      if (p === '/api/pair/resolve' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const sc = String(body.short || '');
        const list = await KV.list({ prefix: 'pair:', limit: 1000 });
        for (const k of list.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.short === sc && v.exp > Date.now()) return json(200, { pairToken: k.name.slice(5) });
        }
        return json(404, { error: 'codigo_invalido' });
      }
      if (p === '/api/pair/offer' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const k = 'pair:' + String(body.pairToken || '');
        const pr = await KV.get(k, 'json');
        if (!pr || pr.exp < Date.now()) return json(404, { error: 'codigo_invalido' });
        pr.claimed = { wrapped: String(body.wrapped || ''), by: auth.u, at: Date.now() };
        await KV.put(k, JSON.stringify(pr), { expirationTtl: 900 });
        return json(200, { ok: true });
      }
      if (p === '/api/list/offer' && req.method === 'POST') {
        const k = 'pair:' + String(body.pairToken || '');
        const pr = await KV.get(k, 'json');
        if (!pr || pr.exp < Date.now()) return json(404, { error: 'codigo_invalido' });
        pr.claimed = { wrapped: String(body.wrapped || ''), by: null, at: Date.now() };
        await KV.put(k, JSON.stringify(pr), { expirationTtl: 900 });
        return json(200, { ok: true });
      }
      if (p === '/api/pair/poll' || p === '/api/list/poll') {
        const k = 'pair:' + (url.searchParams.get('t') || '');
        const pr = await KV.get(k, 'json');
        if (!pr || pr.exp < Date.now()) return json(404, { error: 'expirado' });
        if (!pr.claimed) return json(200, { status: 'pending' });
        await KV.delete(k);
        if (p === '/api/list/poll') return json(200, { status: 'ok', wrapped: pr.claimed.wrapped });
        const t = rand(40), dev = rand(12);
        await KV.put('tok:' + t, JSON.stringify({ u: pr.claimed.by, dev, name: 'TV', created: Date.now() }));
        return json(200, { status: 'ok', token: t, user: pr.claimed.by, device: dev, wrapped: pr.claimed.wrapped });
      }
      if (p === '/api/data' && req.method === 'GET') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const d = (await KV.get('data:' + auth.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
        return json(200, d);
      }
      if (p === '/api/data' && req.method === 'PUT') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const cur = (await KV.get('data:' + auth.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
        if (Number(body.rev) !== cur.rev) return json(409, { error: 'conflito', ...cur });
        const next = { rev: cur.rev + 1, blob: String(body.blob || ''), updatedAt: Date.now() };
        await KV.put('data:' + auth.u, JSON.stringify(next));
        return json(200, { rev: next.rev, updatedAt: next.updatedAt });
      }
      if (p === '/api/devices' && req.method === 'GET') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const list = await KV.list({ prefix: 'tok:', limit: 1000 });
        const out = [];
        for (const k of list.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.u === auth.u) out.push({ id: v.dev, name: v.name, created: v.created, me: k.name.slice(4) === token });
        }
        return json(200, { devices: out });
      }
      if (p === '/api/logout' && req.method === 'POST') {
        if (auth) await KV.delete('tok:' + token);
        return json(200, { ok: true });
      }
      if (p.startsWith('/api/devices/') && req.method === 'DELETE') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const id = p.split('/').pop();
        const list = await KV.list({ prefix: 'tok:', limit: 1000 });
        for (const k of list.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.u === auth.u && v.dev === id) await KV.delete(k.name);
        }
        return json(200, { ok: true });
      }
      return json(404, { error: 'rota' });
    } catch (e) {
      return json(500, { error: String(e && e.message || e) });
    }
  }
};
