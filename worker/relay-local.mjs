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
const env = { SINAL_KV: KV };
const PORT = Number(process.argv[2] || 8142);
http.createServer(async (req, res) => {
  let body = '';
  for await (const c of req) body += c;
  const url = 'http://127.0.0.1:' + PORT + req.url;
  const r = await w.fetch(new Request(url, {
    method: req.method,
    headers: { 'content-type': req.headers['content-type'] || 'application/json', 'cf-connecting-ip': '127.0.0.1', ...(req.headers.authorization ? { authorization: req.headers.authorization } : {}) },
    body: (req.method === 'GET' || req.method === 'HEAD') ? undefined : (body || undefined)
  }), env);
  const txt = await r.text();
  res.writeHead(r.status, { 'content-type': 'application/json', 'access-control-allow-origin': '*', 'access-control-allow-headers': 'content-type,authorization', 'access-control-allow-methods': 'GET,POST,PUT,DELETE,OPTIONS' });
  res.end(txt);
}).listen(PORT, '127.0.0.1', () => console.log('rele local em http://127.0.0.1:' + PORT));
