import w from './worker-v2.js';
const store = new Map();
const KV = {
  async get(k, t) { const v = store.get(k); if (v === undefined) return null; return t === 'json' ? JSON.parse(v) : v; },
  async put(k, v) { store.set(k, v); },
  async delete(k) { store.delete(k); },
  async list(o = {}) { const pre = o.prefix || ''; return { keys: [...store.keys()].filter(k => k.startsWith(pre)).map(name => ({ name })) }; }
};
const env = { SINAL_KV: KV };
const call = (path, { method = 'GET', body, token, ip = '1.1.1.1' } = {}) => w.fetch(
  new Request('https://r.dev' + path, { method, headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}), 'cf-connecting-ip': ip }, body: body ? JSON.stringify(body) : undefined }), env).then(async r => ({ s: r.status, j: await r.json() }));
const ok = (n, c, extra = '') => console.log((c ? 'OK  ' : 'FALHA ') + n + (extra ? ' :: ' + extra : ''));
// cliente: verificador = PBKDF2 da senha (200k), como o app faria
async function auth(pass, email) {
  const k = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const b = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: new TextEncoder().encode('sinal-auth|' + email), iterations: 200000, hash: 'SHA-256' }, k, 256);
  return btoa(String.fromCharCode(...new Uint8Array(b)));
}
const email = 'jose@teste.br';
const A1 = await auth('senha1234', email);
let r = await call('/api/signup', { method: 'POST', body: { email, auth: A1, device: 'TV' } });
ok('criar conta', r.s === 200 && r.j.token && r.j.v === 2, JSON.stringify(r.j).slice(0, 80));
const tok1 = r.j.token;
r = await call('/api/signup', { method: 'POST', body: { email, auth: A1, device: 'TV' } });
ok('conta repetida recusada', r.s === 409 && r.j.error === 'usuario_existe');
r = await call('/api/login', { method: 'POST', body: { email, auth: A1, device: 'Celular' } });
ok('entrar', r.s === 200 && r.j.token, JSON.stringify(r.j).slice(0, 60));
const tok2 = r.j.token;
r = await call('/api/login', { method: 'POST', body: { email, auth: await auth('errada99', email), device: 'x' } });
ok('senha errada recusada', r.s === 401 && r.j.error === 'senha_errada');
// a senha em si nunca vai ao servidor: confere que o corpo nao tem a senha
const raw = JSON.stringify({ email, auth: A1 });
ok('corpo sem senha em texto', !raw.includes('senha1234'));
// limite: 5 erros por email em 15 min
let lim = 0;
for (let i = 0; i < 8; i++) { const q = await call('/api/login', { method: 'POST', body: { email, auth: await auth('errada' + i, email) }, ip: '9.9.9.' + i }); if (q.j.error === 'muitas_tentativas') { lim = i + 1; break; } }
ok('limite de tentativas', lim > 0 && lim <= 7, 'travou na tentativa ' + lim);
// dados
r = await call('/api/data', { token: tok1 });
ok('pacote vazio', r.s === 200 && r.j.rev === 0 && r.j.blob === '');
r = await call('/api/data', { method: 'PUT', token: tok1, body: { rev: 0, blob: 'CIFRADO1' } });
ok('enviar pacote', r.s === 200 && r.j.rev === 1);
r = await call('/api/data', { method: 'PUT', token: tok2, body: { rev: 0, blob: 'CIFRADO2' } });
ok('conflito detectado', r.s === 409 && r.j.blob === 'CIFRADO1');
r = await call('/api/data', { token: tok2 });
ok('segundo aparelho le o pacote', r.j.rev === 1 && r.j.blob === 'CIFRADO1');
r = await call('/api/data', { method: 'PUT', token: tok2, body: { rev: 1, blob: 'X'.repeat(5 * 1024 * 1024) } });
ok('pacote grande recusado', r.s === 413);
// conta nova para o teste de troca de senha (a de cima gastou o limite de erros)
const email2 = 'maria@teste.br';
const B1 = await auth('senha1234', email2);
let rb = await call('/api/signup', { method: 'POST', body: { email: email2, auth: B1, device: 'TV' } });
ok('segunda conta', rb.s === 200);
const tb1 = rb.j.token;
rb = await call('/api/data', { method: 'PUT', token: tb1, body: { rev: 0, blob: 'PACOTE' } });
ok('pacote da segunda conta', rb.s === 200 && rb.j.rev === 1);
// entrar certo depois de 4 erros continua funcionando (sucesso nao gasta tentativa)
for (let i = 0; i < 4; i++) await call('/api/login', { method: 'POST', body: { email: email2, auth: await auth('errada' + i, email2) } });
rb = await call('/api/login', { method: 'POST', body: { email: email2, auth: B1, device: 'TV' } });
ok('entrar certo com 4 erros antes', rb.s === 200, JSON.stringify(rb.j).slice(0, 60));
// trocar senha levando o pacote novo junto
const A2 = await auth('novaSenha99', email2);
r = await call('/api/password', { method: 'POST', token: tb1, body: { auth: B1, newAuth: A2, rev: 1, blob: 'CIFRADO3' } });
ok('trocar senha', r.s === 200 && r.j.rev === 2, JSON.stringify(r.j));
r = await call('/api/login', { method: 'POST', body: { email: email2, auth: A2, device: 'TV' } });
ok('entra com a senha nova', r.s === 200, JSON.stringify(r));
r = await call('/api/login', { method: 'POST', body: { email: email2, auth: B1, device: 'TV' } });
ok('senha velha nao entra', r.s === 401, JSON.stringify(r));
// aparelhos
r = await call('/api/devices', { token: tok2 });
ok('lista de aparelhos', r.s === 200 && r.j.devices.length >= 2, JSON.stringify(r.j.devices.map(d => d.name)));
r = await call('/api/devices/all', { method: 'DELETE', token: tok2 });
ok('sair de todos', r.s === 200 && r.j.removed >= 2);
r = await call('/api/data', { token: tok1 });
ok('token antigo morreu', r.s === 401);
console.log('TOTAL chaves KV:', store.size);
