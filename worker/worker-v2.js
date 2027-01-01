// Sinal sync v2 — Cloudflare Worker (KV binding: SINAL_KV)
// 1.9.159: o aparelho manda um verificador (PBKDF2 da senha feito no aparelho),
// nunca a senha. Aqui guardamos outro PBKDF2 desse verificador, com sal por conta.
// O pacote (listas/perfis/favoritos) sobe cifrado no aparelho; este servidor nao abre.

const ITER = 100000;          // custo do hash guardado aqui (a Cloudflare recusa acima de 100000)
const TOKEN_DAYS = 90;
const MAX_BLOB = 4 * 1024 * 1024;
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
const newSalt = () => b64(crypto.getRandomValues(new Uint8Array(16)));

async function pbkdf2(pass, salt, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: Uint8Array.from(atob(salt), c => c.charCodeAt(0)), iterations: iter || ITER, hash: 'SHA-256' },
    key, 256);
  return b64(bits);
}

const mailOK = u => /^[^@\s]{1,64}@[^@\s]{1,}\.[a-z]{2,}$/.test(u);
const authOK = a => typeof a === 'string' && /^[A-Za-z0-9+/=]{20,80}$/.test(a);

async function rateHit(KV, key, ttl) {
  const k = 'rl:' + key;
  const n = Number(await KV.get(k)) || 0;
  await KV.put(k, String(n + 1), { expirationTtl: ttl });
  return n + 1;
}
async function ratePeek(KV, key) {
  return Number(await KV.get('rl:' + key)) || 0;
}

async function newSession(KV, u, name) {
  const t = rand(40), dev = rand(12);
  await KV.put('tok:' + t, JSON.stringify({ u, dev, name: String(name || 'aparelho'), created: Date.now() }),
    { expirationTtl: TOKEN_DAYS * 86400 });
  return { token: t, device: dev };
}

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
        const a = String(body.auth || '');
        if (!mailOK(u)) return json(400, { error: 'email_invalido' });
        if (!authOK(a)) return json(400, { error: 'senha_curta' });
        /* conta de teste antiga (sem v) e refeita do zero, senao ficaria presa para sempre */
        const ex = await KV.get('user:' + u, 'json');
        if (ex && ex.v) return json(409, { error: 'usuario_existe' });
        if (await rateHit(KV, 'sip:' + (req.headers.get('cf-connecting-ip') || 'x'), 3600) > 30) return json(429, { error: 'muitas_tentativas' });
        const salt = newSalt();
        await KV.put('user:' + u, JSON.stringify({ v: 2, salt, hash: await pbkdf2(a, salt), created: Date.now() }));
        const s = await newSession(KV, u, body.device);
        return json(200, { token: s.token, user: u, device: s.device, v: 2 });
      }
      if (p === '/api/login' && req.method === 'POST') {
        const u = String(body.email || '').toLowerCase().trim();
        const a = String(body.auth || '');
        if (!mailOK(u)) return json(400, { error: 'email_invalido' });
        if (!authOK(a)) return json(400, { error: 'senha_curta' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        /* 1.9.159: so senha errada conta no limite. Entrar certo nunca gasta tentativa. */
        if (await ratePeek(KV, 'lip:' + ip) >= 40) return json(429, { error: 'muitas_tentativas' });
        if (await ratePeek(KV, 'lemail:' + u) >= 5) return json(429, { error: 'muitas_tentativas' });
        const usr = await KV.get('user:' + u, 'json');
        if (!usr) return json(401, { error: 'nao_encontrado' });
        if (!usr.v) return json(409, { error: 'conta_antiga' });
        if (await pbkdf2(a, usr.salt) !== usr.hash) {
          await rateHit(KV, 'lip:' + ip, 900);
          await rateHit(KV, 'lemail:' + u, 900);
          return json(401, { error: 'senha_errada' });
        }
        await KV.delete('rl:lemail:' + u);
        const s = await newSession(KV, u, body.device);
        return json(200, { token: s.token, user: u, device: s.device, v: 2 });
      }
      if (p === '/api/password' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const usr = await KV.get('user:' + auth.u, 'json');
        if (!usr || !usr.v) return json(409, { error: 'conta_antiga' });
        if (await pbkdf2(String(body.auth || ''), usr.salt) !== usr.hash) return json(401, { error: 'senha_errada' });
        const na = String(body.newAuth || '');
        if (!authOK(na)) return json(400, { error: 'senha_curta' });
        // pacote novo (cifrado com a chave nova) entra junto, para nao ficar senha nova com pacote velho
        if (body.blob != null) {
          const cur = (await KV.get('data:' + auth.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
          if (Number(body.rev) !== cur.rev) return json(409, { error: 'conflito', rev: cur.rev, updatedAt: cur.updatedAt, blob: cur.blob });
          const blob = String(body.blob || '');
          if (blob.length > MAX_BLOB) return json(413, { error: 'grande' });
          const nx = { rev: cur.rev + 1, blob, updatedAt: Date.now() };
          await KV.put('data:' + auth.u, JSON.stringify(nx));
          var novaRev = nx.rev;
        }
        const salt = newSalt();
        await KV.put('user:' + auth.u, JSON.stringify({ ...usr, v: 2, salt, hash: await pbkdf2(na, salt), changed: Date.now() }));
        /* senha nova = chave nova: as outras sessoes nao conseguem mais abrir o pacote,
           entao sao encerradas aqui. Cada aparelho entra de novo com a senha nova. */
        let encerradas = 0;
        const toks = await KV.list({ prefix: 'tok:', limit: 1000 });
        for (const k of toks.keys) {
          if (k.name.slice(4) === token) continue;
          const v = await KV.get(k.name, 'json');
          if (v && v.u === auth.u) { await KV.delete(k.name); encerradas++; }
        }
        return json(200, { ok: true, rev: novaRev, others: encerradas });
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
        const s = await newSession(KV, pr.claimed.by, 'TV');
        return json(200, { status: 'ok', token: s.token, user: pr.claimed.by, device: s.device, wrapped: pr.claimed.wrapped });
      }
      if (p === '/api/data' && req.method === 'GET') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const d = (await KV.get('data:' + auth.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
        return json(200, d);
      }
      if (p === '/api/data' && req.method === 'PUT') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const blob = String(body.blob || '');
        if (blob.length > MAX_BLOB) return json(413, { error: 'grande' });
        const cur = (await KV.get('data:' + auth.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
        if (Number(body.rev) !== cur.rev) return json(409, { error: 'conflito', ...cur });
        const next = { rev: cur.rev + 1, blob, updatedAt: Date.now() };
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
      if (p === '/api/devices/all' && req.method === 'DELETE') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const list = await KV.list({ prefix: 'tok:', limit: 1000 });
        let n = 0;
        for (const k of list.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.u === auth.u) { await KV.delete(k.name); n++; }
        }
        return json(200, { ok: true, removed: n });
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
