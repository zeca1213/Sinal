// rele local para teste do app (mesmas rotas do Worker, KV em memoria)
import http from 'node:http';
import w from './worker-v2.js';
const store = new Map();
const KV = {
  async get(k, t) { const v = store.get(k); if (v === undefined) return null; return t === 'json' ? JSON.parse(v) : v; },
  async put(k, v) { store.set(k, v); },
  async delete(k) { store.delete(k); },
  async list(o = {}) { const pre = o.prefix || ''; return { keys: [...store.keys()].filter(k => k.startsWith(pre)).map(name => ({ name })) }; }
};
const env = { SINAL_KV: KV, ADMIN_EMAIL: process.env.ADMIN_EMAIL || 'admin@sinal.test', APPROVAL: process.env.APPROVAL || 'on', ADMIN_BOOT: process.env.ADMIN_BOOT || '', TMDB_KEY: process.env.TMDB_KEY || '', OPENSUBS_KEY: process.env.OPENSUBS_KEY || '', ALLOW_TEST_DOMAINS: process.env.ALLOW_TEST_DOMAINS || '0' };
try {
  for (const line of (await import('node:fs')).readFileSync('/workspace/sinal/android/.keys.env', 'utf8').split('\n')) {
    const m = line.match(/^(TMDB_KEY|OPENSUBS_KEY)=["']?(.+?)["']?$/);
    if (m && !process.env[m[1]]) env[m[1]] = m[2];
  }
  console.log('chaves locais:', Object.keys(env).filter(k => k.endsWith('_KEY')).join(', '));
} catch (e) { console.log('sem .keys.env'); }
const PORT = Number(process.argv[2] || 8142);
http.createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  const url = 'http://127.0.0.1:' + PORT + req.url;
  let r;
  try {
  r = await w.fetch(new Request(url, {
    method: req.method,
    headers: { 'content-type': req.headers['content-type'] || 'application/json', 'cf-connecting-ip': '127.0.0.1', ...(req.headers.authorization ? { authorization: req.headers.authorization } : {}) },
    body: (req.method === 'GET' || req.method === 'HEAD') ? undefined : (body || undefined)
  }), env);
  } catch (e) { res.writeHead(500, { 'content-type': 'application/json', 'access-control-allow-origin': '*' }); res.end(JSON.stringify({ error: String(e && e.message || e) })); return; }
  const txt = await r.text();
  if (process.env.LOGREQ) console.log(new Date().toISOString().slice(11,23), req.method, req.url.slice(0,110), r.status, txt.length);
  const h = { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type,authorization', 'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS' };
  const ct = r.headers.get('content-type'); if (ct) h['content-type'] = ct;
  const cc = r.headers.get('cache-control'); if (cc) h['cache-control'] = cc;
  const xr = r.headers.get('x-robots-tag'); if (xr) h['x-robots-tag'] = xr;
  res.writeHead(r.status, h);
  res.end(txt);
}).listen(PORT, '127.0.0.1', () => console.log('rele local em http://127.0.0.1:' + PORT));
