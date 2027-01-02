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

/* 1.9.164 (pedido dele): cadastro com e-mail temporario/descartavel e recusado na hora.
   Duas checagens: dominio conhecido e pedaco do dominio (tempmail, 10minutemail...).
   Tambem recusa TLD que nao entrega e-mail (invalid, test, local, example) - menos no
   rele de teste local, que usa esses dominios de proposito. */
const BAD_DOMAINS = new Set(('mailinator.com,mailinator.net,mailinator2.com,notmailinator.com,'
  + 'yopmail.com,yopmail.fr,yopmail.net,cool.fr,maildrop.cc,mailnesia.com,mailcatch.com,'
  + 'guerrillamail.com,guerrillamail.net,guerrillamail.org,guerrillamail.biz,guerrillamail.de,'
  + 'sharklasers.com,grr.la,spam4.me,pokemail.net,10minutemail.com,10minutemail.net,10minutemail.org,'
  + 'tempmail.com,temp-mail.org,temp-mail.io,tempmailo.com,tempr.email,tempinbox.com,tempail.com,'
  + 'trashmail.com,trashmail.de,trash-mail.com,throwawaymail.com,throwaway.email,dispostable.com,'
  + 'getnada.com,nada.email,mohmal.com,fakeinbox.com,fake-mail.net,spamgourmet.com,spambog.com,'
  + 'mail-temp.com,mailmetrash.com,mailsac.com,mintemail.com,emailondeck.com,inboxbear.com,'
  + 'burnermail.io,anonbox.net,byom.de,kurzepost.de,einrot.com,flurred.com,nospamfor.us,'
  + 'spamavert.com,harakirimail.com,linshiyou.com,mail7.io,mailpoof.com,1secmail.com,1secmail.net,'
  + '1secmail.org,emlhub.com,emltmp.com,zlorp.com,mailslurp.com,mailtemp.net,moakt.com,'
  + 'dropmail.me,emailfake.com,generator.email,fakemail.net,tempemail.net,temporarymail.com,'
  + 'mytemp.email,temp-mail.plus,tempmail.plus,mailto.plus,privy-mail.com,'
  + 'smailpro.com,temp-mail.co,temp-mail.dev,tmpmail.com,tmpbox.email,tmails.ml,'
  + 'instantemailaddress.com,spamfree24.org,wegwerfemail.de,trashmail.ws,getairmail.com,'
  + 'mailsac.net,mailforspam.com,spamex.com,mailnull.com,mailzilla.com,safetymail.info').split(','));
const BAD_WORDS = ['mailinator', 'yopmail', 'guerrillamail', '10minutemail', 'minutemail', 'tempmail',
  'temp-mail', 'tempemail', 'trashmail', 'trash-mail', 'throwaway', 'disposable', 'fakeinbox',
  'fakemail', 'maildrop', 'getnada', 'nada.email', 'mohmal', 'sharklasers', 'spamgourmet',
  'mytemp', 'burnermail', 'mailnesia', 'mailcatch', 'dispostable', 'tempr.email', 'wegwerf',
  'mailmetrash', 'mailsac', 'inboxbear', 'dropmail', 'emailfake', 'generator.email', 'zlorp',
  'tmpmail', 'moakt', 'smailpro', 'tempail', 'spambog', 'mail7.io', '1secmail'];
const BAD_TLDS = ['.invalid', '.test', '.local', '.localhost', '.example'];
function mailTemporario(u, env) {
  const dom = String(u || '').toLowerCase().split('@')[1] || '';
  if (!dom) return true;
  if (BAD_DOMAINS.has(dom)) return true;
  for (const w of BAD_WORDS) if (dom.indexOf(w) >= 0) return true;
  if (!(env && env.ALLOW_TEST_DOMAINS === '1')) {
    for (const t of BAD_TLDS) if (dom.endsWith(t)) return true;
  }
  return false;
}
/* 1.9.161: controle de cadastros. O e-mail do admin vem do rele (secret ADMIN_EMAIL),
   nunca do codigo. Aprovacao previa ligada por padrao: quem se cadastra fica pendente. */
const adminMail = env => String((env && env.ADMIN_EMAIL) || '').toLowerCase().trim();
const isAdmin = (env, u) => { const a = adminMail(env); return !!a && u === a; };
const approvalOn = env => String((env && env.APPROVAL) || 'on').toLowerCase() !== 'off';
const stOf = usr => (usr && usr.status) || 'active';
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

const TMDB_OK = [
  /^search\/(movie|tv|multi)$/,
  /^(movie|tv)\/\d+$/,
  /^(movie|tv)\/\d+\/(videos|recommendations|similar|credits|release_dates|content_ratings)$/,
  /^tv\/\d+\/season\/\d+$/,
  /^discover\/(movie|tv)$/,
  /^trending\/(movie|tv|all)\/(day|week)$/
];
const OS_OK = [/^subtitles$/, /^download$/, /^infos\/formats$/];

/* limite por IP na memoria do Worker: nao gasta escrita do KV (o KV gratis tem
   1.000 escritas por dia, e cada capa gastaria uma) e nao guarda nada em log. */
const RL = new Map();
function rateMem(ip, limit, tag) {
  /* 1.9.162: cada grupo de rota tem seu proprio contador. Antes todos dividiam o mesmo
     numero por minuto, entao as capas do TMDB (240) estouravam o limite da recuperacao (20). */
  const key = (tag || 'g') + '|' + ip;
  const min = Math.floor(Date.now() / 60000);
  const cur = RL.get(key);
  if (!cur || cur.min !== min) { RL.set(key, { min, n: 1 }); if (RL.size > 4000) RL.clear(); return true; }
  cur.n++;
  return cur.n <= limit;
}

function withCors(r) {
  const out = new Response(r.body, r);
  out.headers.set('access-control-allow-origin', '*');
  out.headers.set('access-control-allow-headers', 'content-type,authorization');
  out.headers.set('access-control-allow-methods', 'GET,POST,PUT,DELETE,OPTIONS');
  return out;
}

function cacheKeyOf(env, tag, path, realUrl) {
  return new Request('https://sinal-cache.local/' + tag + '/' + path + '?' + new URL(realUrl).searchParams.toString().replace(String(env.TMDB_KEY || env.OPENSUBS_KEY || ''), 'k'), { method: 'GET' });
}
/* 1.9.195: le o que ja esta guardado sem cobrar limite de IP */
async function cachePeek(env, tag, path, realUrl) {
  try {
    if (typeof caches === 'undefined' || !caches.default) return null;
    return await caches.default.match(cacheKeyOf(env, tag, path, realUrl));
  } catch (e) { return null; }
}
async function cached(env, req, tag, path, realUrl, ttl, headers) {
  /* no Node (teste local) nao existe caches.default: segue sem cache */
  const cache = (typeof caches !== 'undefined' && caches.default) ? caches.default : null;
  const key = cacheKeyOf(env, tag, path, realUrl);
  let hit = cache ? await cache.match(key) : null;
  if (hit) return withCors(hit);
  let r;
  try { r = await fetch(realUrl, { headers }); } catch (e) { return json(502, { error: 'fora' }); }
  if (!r.ok) return withCors(r);
  const body = await r.text();
  const out = new Response(body, { status: 200, headers: { 'content-type': r.headers.get('content-type') || 'application/json', 'cache-control': 'public, max-age=' + ttl } });
  try { if (cache) await cache.put(key, out.clone()); } catch (e) {}
  return withCors(out);
}


/* ---------- controle de cadastros (1.9.161) ---------- */
async function devicesByUser(KV) {
  const out = {};
  try {
    const toks = await KV.list({ prefix: 'tok:', limit: 1000 });
    for (const k of toks.keys) {
      const v = await KV.get(k.name, 'json');
      if (!v || !v.u) continue;
      const cur = out[v.u] || { n: 0, last: 0 };
      cur.n++;
      if ((v.created || 0) > cur.last) cur.last = v.created || 0;
      out[v.u] = cur;
    }
  } catch (e) {}
  return out;
}
async function listUsers(KV, dev) {
  const out = [];
  let cursor = null;
  do {
    const opts = { prefix: 'user:', limit: 1000 };
    if (cursor) opts.cursor = cursor;
    const r = await KV.list(opts);
    for (const k of r.keys) {
      const usr = await KV.get(k.name, 'json');
      if (!usr) continue;
      const u = k.name.slice(5);
      out.push({ email: u, created: usr.created || 0, status: stOf(usr), devices: (dev[u] || {}).n || 0, lastSeen: (dev[u] || {}).last || 0,
        profiles: Array.isArray(usr.profiles) ? usr.profiles : [], pinReset: Array.isArray(usr.pinReset) ? usr.pinReset : [] });
    }
    cursor = r.list_complete ? null : r.cursor;
  } while (cursor);
  out.sort((a, b) => (b.created || 0) - (a.created || 0));
  return out;
}

/* pagina de administracao: HTML unico, sem nada externo, sem indexacao */

/* 1.9.164 (pedido dele): a TV mostra um QR; quem escaneia cai nesta pagina no celular,
   digita e-mail e senha, e a TV entra sozinha - sem digitar nada no controle.
   A senha nao sai daqui: o celular manda so o verificador e a chave da conta ja
   embrulhada com o codigo da TV. */
const TV_HTML = [
'<!doctype html><html lang="pt-BR"><meta charset="utf-8">',
'<meta name="viewport" content="width=device-width,initial-scale=1">',
'<title>Sinal - entrar na TV</title>',
'<style>body{margin:0;background:#0a0c14;color:#e8ecf4;font:16px system-ui,-apple-system,Segoe UI,Roboto,sans-serif}',
'.w{max-width:430px;margin:0 auto;padding:24px 20px}h1{font-size:21px;margin:0 0 4px}',
'p{color:#9aa6bd;font-size:14px;line-height:1.5}',
'input{width:100%;box-sizing:border-box;margin:6px 0;padding:14px;border-radius:12px;border:1px solid #2a3346;background:#12161f;color:#e8ecf4;font-size:16px}',
'button{width:100%;margin-top:8px;padding:14px;border-radius:12px;border:0;background:#4b5bd0;color:#fff;font-size:16px;font-weight:600}',
'button.alt{background:#1b2230;color:#cfd6e6;font-weight:500}',
'#m{margin-top:12px;font-size:14px;min-height:20px}.ok{color:#5fd08a}.erro{color:#ff8b8b}',
'.code{font-size:19px;letter-spacing:2px;color:#fff;word-break:break-all;margin:8px 0}',
'.hide{display:none}</style>',
'<div class="w"><h1>Sinal na TV</h1>',
'<p id="sub">Entre, crie sua conta ou recupere a senha por aqui. A TV segue o que você fizer neste celular.</p>',
'<div id="fLogin">',
'<input id="e" type="email" inputmode="email" autocapitalize="off" autocorrect="off" spellcheck="false" placeholder="voce@email.com">',
'<input id="p" type="password" placeholder="sua senha">',
'<button id="go">Entrar na TV</button>',
'<button class="alt" id="toCreate">Criar conta</button>',
'<button class="alt" id="toRecover">Esqueci a senha</button>',
'</div>',
'<div id="fCreate" class="hide">',
'<input id="ce" type="email" inputmode="email" autocapitalize="off" spellcheck="false" placeholder="seu e-mail">',
'<input id="cp" type="password" placeholder="senha (minimo 6)">',
'<input id="cp2" type="password" placeholder="repita a senha">',
'<button id="cgo">Criar conta e conectar a TV</button>',
'<div id="codigo"></div>',
'<button class="alt" id="cBack">Voltar</button>',
'</div>',
'<div id="fRecover" class="hide">',
'<input id="re" type="email" inputmode="email" autocapitalize="off" spellcheck="false" placeholder="e-mail da conta">',
'<input id="rc" autocapitalize="characters" spellcheck="false" placeholder="codigo de recuperacao">',
'<input id="rp" type="password" placeholder="senha nova (minimo 6)">',
'<input id="rp2" type="password" placeholder="repita a senha nova">',
'<button id="rgo">Trocar a senha e conectar a TV</button>',
'<button class="alt" id="rBack">Voltar</button>',
'</div>',
'<p id="m"></p></div>',
'<script>',
'function el(i){return document.getElementById(i)}function msg(t,c){var m=el("m");m.textContent=t;m.className=c||""}',
'function b64(u8){var s="";for(var i=0;i<u8.length;i++)s+=String.fromCharCode(u8[i]);return btoa(s)}',
'function fb(s){var b=atob(s),u=new Uint8Array(b.length);for(var i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u}',
'function pb(pass,salt){var e=new TextEncoder();return crypto.subtle.importKey("raw",e.encode(pass),"PBKDF2",false,["deriveBits"]).then(function(k){',
' return crypto.subtle.deriveBits({name:"PBKDF2",salt:e.encode(salt),iterations:200000,hash:"SHA-256"},k,256)}).then(function(b){return b64(new Uint8Array(b))})}',
'function enc(obj,kb){var e=new TextEncoder();return crypto.subtle.importKey("raw",fb(kb),"AES-GCM",false,["encrypt"]).then(function(k){',
' var iv=crypto.getRandomValues(new Uint8Array(12));return crypto.subtle.encrypt({name:"AES-GCM",iv:iv},k,e.encode(JSON.stringify(obj))).then(function(ct){',
'  var o=new Uint8Array(12+ct.byteLength);o.set(iv,0);o.set(new Uint8Array(ct),12);return b64(o)})})}',
'function dec(str,kb){return crypto.subtle.importKey("raw",fb(kb),"AES-GCM",false,["decrypt"]).then(function(k){',
' var a=fb(str),iv=a.slice(0,12),ct=a.slice(12);return crypto.subtle.decrypt({name:"AES-GCM",iv:iv},k,ct)}).then(function(b){return JSON.parse(new TextDecoder().decode(b))})}',
'function post(path,body){return fetch(path,{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify(body)}).then(function(r){return r.json().then(function(j){return {s:r.status,j:j}})})}',
'var T=new URLSearchParams(location.search).get("t")||"";',
'var CR="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";',
'function novoCodigo(){var a=[];var r=crypto.getRandomValues(new Uint8Array(20));for(var i=0;i<20;i++)a.push(CR[r[i]%CR.length]);',
' var s=a.join("");return [s.slice(0,4),s.slice(4,8),s.slice(8,12),s.slice(12,16),s.slice(16,20)].join("-")}',
'function mostra(id){["fLogin","fCreate","fRecover"].forEach(function(x){el(x).className=(x===id?"":"hide")})}',
'function erro(e){return e==="nao_encontrado"?"E-mail nao encontrado. Confira ou crie a conta.":e==="senha_errada"?"Senha errada.":',
' e==="pendente"?"Conta aguardando aprovacao do administrador.":e==="codigo_invalido"?"O codigo da TV expirou. Feche e abra a tela de entrar na TV.":',
' e==="muitas_tentativas"?"Muitas tentativas. Espere alguns minutos.":e==="email_temporario"?"Esse e-mail nao vale: use um e-mail de verdade.":',
' e==="usuario_existe"?"Esse e-mail ja tem conta. Use Entrar.":e==="sem_codigo"?"Essa conta nao tem codigo de recuperacao.":',
' e==="codigo_errado"?"Esse codigo nao confere com a conta.":"Nao deu certo: "+e}',
'function conecta(mail,pass,aviso){var ver,key,wk;return pb(pass,"sinal-auth|"+mail).then(function(v){ver=v;return pb(pass,"sinal-e2e|"+mail)})',
' .then(function(k){key=k;return pb(T,"sinal-pair")}).then(function(w){wk=w;return enc({key:key},wk)}).then(function(wrapped){',
'  return post("/api/pair/login",{pairToken:T,email:mail,auth:ver,wrapped:wrapped})}).then(function(o){',
'  if(o.s===200){msg(aviso||"Pronto! A TV ja esta entrando na sua conta. Pode fechar esta pagina.","ok");return true}',
'  if(o.j.error==="pendente"){post("/api/pair/state",{pairToken:T,state:"pending",email:mail});msg("Conta criada. A TV esta esperando a aprovacao do administrador. Deixe esta pagina aberta que eu aviso quando liberar.","");',
'   esperaAprovacao(mail,pass);return false}',
'  msg(erro(o.j.error),"erro");return false})}',
'function esperaAprovacao(mail,pass){var t=setInterval(function(){pb(pass,"sinal-auth|"+mail).then(function(v){return post("/api/login",{email:mail,auth:v,device:"TV"})})',
' .then(function(o){if(o.s===200){clearInterval(t);conecta(mail,pass,"Aprovado! A TV ja esta entrando na sua conta.")}}).catch(function(){})},8000)}',
'el("go").onclick=function(){var mail=(el("e").value||"").trim().toLowerCase(),pass=el("p").value||"";',
' if(!/^[^@\\s]{1,64}@[^@\\s]{1,}\\.[a-z]{2,}$/.test(mail)){msg("Digite um e-mail valido.","erro");return}',
' if(pass.length<6){msg("A senha precisa de 6 ou mais.","erro");return}',
' msg("Conectando...");conecta(mail,pass)}',
'el("toCreate").onclick=function(){mostra("fCreate");msg("")}',
'el("toRecover").onclick=function(){mostra("fRecover");msg("")}',
'el("cBack").onclick=function(){mostra("fLogin");msg("")}',
'el("rBack").onclick=function(){mostra("fLogin");msg("")}',
'el("cgo").onclick=function(){var mail=(el("ce").value||"").trim().toLowerCase(),p1=el("cp").value||"",p2=el("cp2").value||"";',
' if(!/^[^@\\s]{1,64}@[^@\\s]{1,}\\.[a-z]{2,}$/.test(mail)){msg("Digite um e-mail valido.","erro");return}',
' if(p1.length<6){msg("A senha precisa de 6 ou mais.","erro");return}',
' if(p1!==p2){msg("As senhas nao sao iguais.","erro");return}',
' msg("Criando a conta...");var cod=novoCodigo(),ver,key,recA,recW;',
' pb(p1,"sinal-auth|"+mail).then(function(v){ver=v;return pb(p1,"sinal-e2e|"+mail)}).then(function(k){key=k;return pb(cod,"sinal-rec|"+mail)})',
' .then(function(rv){recA=rv;return enc({key:key},rv)}).then(function(w){recW=w;return post("/api/signup",{email:mail,auth:ver,recAuth:recA,recWrap:recW,device:"TV"})})',
' .then(function(o){if(o.s!==200){msg(erro(o.j.error),"erro");return}',
'  el("codigo").innerHTML="<b>Guarde este codigo de recuperacao:</b><div class=\\"code\\">"+cod+"</div><span style=\\"color:#9aa6bd;font-size:13px\\">Ele e o unico jeito de voltar a conta se esquecer a senha.</span>";',
'  if(o.j.pending){post("/api/pair/state",{pairToken:T,state:"pending",email:mail});esperaAprovacao(mail,p1);return}',
'  conecta(mail,p1,"Conta criada e TV conectada. Guarde o codigo acima.")})}',
'el("rgo").onclick=function(){var mail=(el("re").value||"").trim().toLowerCase(),cod=(el("rc").value||"").trim().toUpperCase(),p1=el("rp").value||"",p2=el("rp2").value||"";',
' if(!/^[^@\\s]{1,64}@[^@\\s]{1,}\\.[a-z]{2,}$/.test(mail)){msg("Digite o e-mail da conta.","erro");return}',
' if(cod.replace(/[^A-Z0-9]/g,"").length<12){msg("Digite o codigo de recuperacao completo.","erro");return}',
' if(p1.length<6){msg("A senha nova precisa de 6 ou mais.","erro");return}',
' if(p1!==p2){msg("As senhas nao sao iguais.","erro");return}',
' msg("Trocando a senha...");var rv,velha,rt,rev,pacote;',
' pb(cod,"sinal-rec|"+mail).then(function(v){rv=v;return post("/api/recover/begin",{email:mail,recAuth:v})})',
' .then(function(o){if(o.s!==200){msg(erro(o.j.error),"erro");return Promise.reject("fim")}',
'  rt=o.j.token;return dec(o.j.recWrap||"",rv).then(function(w){velha=w.key})})',
' .then(function(){return fetch("/api/data",{headers:{authorization:"Bearer "+rt}}).then(function(r){return r.json()})})',
' .then(function(d){rev=d.rev||0;if(!d.blob)return null;return dec(d.blob,velha).catch(function(){return null})})',
' .then(function(p){pacote=p||{v:3,playlists:[],profiles:[],deleted:[]};return pb(p1,"sinal-e2e|"+mail)})',
' .then(function(nova){return pb(cod,"sinal-rec|"+mail).then(function(v2){return enc({key:nova},v2).then(function(w2){',
'  return enc(pacote,nova).then(function(blob){return pb(p1,"sinal-auth|"+mail).then(function(nv){',
'   return post("/api/recover/finish",{rtoken:rt,newAuth:nv,blob:blob,rev:rev,recWrap:w2,device:"TV"})})})})})})',
' .then(function(o){if(!o||o.s!==200){msg(erro(o&&o.j&&o.j.error||"sem_recuperacao"),"erro");return}conecta(mail,p1,"Senha trocada e TV conectada.")})',
' .catch(function(e){if(e!=="fim")msg("Nao deu certo: "+e,"erro")})}',
'</script></html>'
].join('\n');

const ADMIN_HTML = [
'<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">',
'<meta name="viewport" content="width=device-width,initial-scale=1">',
'<meta name="robots" content="noindex,nofollow"><title>Sinal - cadastros</title>',
'<style>',
'body{margin:0;font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0b0d12;color:#e8ecf4}',
'.w{max-width:760px;margin:0 auto;padding:24px 18px 60px}',
'h1{font-size:20px;margin:0 0 4px}p.sub{color:#93a0b5;margin:0 0 18px;font-size:14px}',
'label{display:block;font-size:13px;color:#93a0b5;margin:12px 0 4px}',
'input{width:100%;box-sizing:border-box;height:46px;border-radius:10px;border:1px solid #253044;background:#121722;color:#e8ecf4;padding:0 12px;font-size:16px}',
'button{height:44px;border-radius:10px;border:0;background:#6c7bff;color:#fff;font-size:15px;font-weight:600;padding:0 16px;margin-top:14px;cursor:pointer}',
'button.ghost{background:#1a2130;border:1px solid #2a3648;color:#cbd6e6;font-weight:500}',
'button.rm{background:#3a1c22;border:1px solid #6b2b35;color:#ffb3bd;font-weight:500;margin:0}',
'button.ok{background:#173a28;border:1px solid #2b6b4a;color:#a8f0c6;font-weight:500;margin:0}',
'.card{background:#121722;border:1px solid #212b3a;border-radius:12px;padding:12px 14px;margin:10px 0;display:flex;gap:12px;align-items:center;flex-wrap:wrap}',
'.card .g{flex:1;min-width:220px}.mail{font-weight:600;word-break:break-all}',
'.meta{font-size:13px;color:#93a0b5}.pend{border-color:#6b5a2b;background:#1c1a12}',
'.tag{font-size:12px;padding:2px 8px;border-radius:999px;background:#1a2130;color:#cbd6e6;margin-left:6px}',
'.tag.p{background:#3a2f12;color:#ffd479}.tag.a{background:#173a28;color:#a8f0c6}',
'.msg{font-size:14px;margin:10px 0}.erro{color:#ff9aa6}.bom{color:#a8f0c6}',
'.hide{display:none}',
'</style></head><body><div class="w">',
'<h1>Sinal - cadastros</h1><p class="sub">Area do dono do app. Entre com o e-mail e a senha da sua conta.</p>',
'<div id="login">',
'<label for="e">E-mail</label><input id="e" type="email" autocapitalize="off" autocomplete="username" placeholder="voce@email.com">',
'<label for="p">Senha</label><input id="p" type="password" autocomplete="current-password">',
'<button id="go">Entrar</button><div id="m1" class="msg"></div>',
'<p class="meta" style="margin-top:20px"><a href="#" id="abrirBoot" style="color:#8f9dff">Primeiro acesso do dono (codigo do rele)</a></p>',
'<div id="bootBox" class="hide"><label for="be">E-mail do dono</label><input id="be" type="email" autocapitalize="off" placeholder="o e-mail cadastrado no rele">',
'<label for="bc">Codigo do rele</label><input id="bc" autocapitalize="off">',
'<label for="bp">Senha nova da conta do dono</label><input id="bp" type="password">',
'<button id="bgo">Criar ou recuperar a conta do dono</button><div id="m3" class="msg"></div></div></div>',
'<div id="painel" class="hide">',
'<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-bottom:6px">',
'<button class="ghost" id="at">Atualizar</button><button class="ghost" id="sair">Sair</button>',
'<span class="meta" id="quem" style="margin-left:auto"></span></div>',
'<div id="m2" class="msg"></div><div id="lista"></div></div>',
'</div><script>',
'var TOK=sessionStorage.getItem("sinaladm")||"";',
'function el(i){return document.getElementById(i)}',
'function msg(i,t,c){var m=el(i);m.className="msg "+(c||"");m.textContent=t||""}',
'function b64(u8){var s="";for(var i=0;i<u8.length;i++)s+=String.fromCharCode(u8[i]);return btoa(s)}',
'function verifier(pass,email){var enc=new TextEncoder();',
' return crypto.subtle.importKey("raw",enc.encode(pass),"PBKDF2",false,["deriveBits"]).then(function(k){',
'  return crypto.subtle.deriveBits({name:"PBKDF2",salt:enc.encode("sinal-auth|"+email),iterations:200000,hash:"SHA-256"},k,256);',
' }).then(function(b){return b64(new Uint8Array(b))})}',
'function api(path,opt){opt=opt||{};var h={"content-type":"application/json"};if(TOK)h.authorization="Bearer "+TOK;',
' return fetch(path,{method:opt.method||(opt.body?"POST":"GET"),headers:h,body:opt.body?JSON.stringify(opt.body):undefined}).then(function(r){',
'  return r.text().then(function(t){var j={};try{j=JSON.parse(t||"{}")}catch(e){};if(r.status>=400){var er=new Error(j.error||("http "+r.status));er.status=r.status;throw er}return j})})}',
'function entrar(){var email=(el("e").value||"").trim().toLowerCase(),pass=el("p").value||"";',
' if(!email||pass.length<6){msg("m1","Digite o e-mail e a senha.","erro");return}',
' msg("m1","Entrando...","");',
' verifier(pass,email).then(function(v){return api("/api/login",{body:{email:email,auth:v,device:"Admin web"}})}).then(function(r){',
'  TOK=r.token;sessionStorage.setItem("sinaladm",TOK);el("login").className="hide";el("painel").className="";carregar()',
' }).catch(function(e){msg("m1",e.message==="pendente"?"Essa conta esta aguardando aprovacao.":e.message==="sem_permissao"?"Essa conta nao e admin.":"Nao entrou: "+e.message,"erro")})}',
'function quando(t){if(!t)return "-";var d=new Date(t);function z(n){return(n<10?"0":"")+n}',
' return z(d.getDate())+"/"+z(d.getMonth()+1)+"/"+d.getFullYear()+" "+z(d.getHours())+":"+z(d.getMinutes())}',
'function carregar(){api("/api/admin/users").then(function(r){',
'  el("quem").textContent=(r.users||[]).length+" conta(s)";',
'  var h="";if(!r.users||!r.users.length)h="<p class=\\"meta\\">Nenhuma conta ainda.</p>";',
'  (r.users||[]).forEach(function(u){',
'   h+="<div class=\\"card"+(u.status==="pending"?" pend":"")+"\\"><div class=\\"g\\"><div class=\\"mail\\">"+u.email+',
'   (u.status==="pending"?"<span class=\\"tag p\\">pendente</span>":"<span class=\\"tag a\\">ativo</span>")+"</div><div class=\\"meta\\">criada em "+quando(u.created)+',
'   " - "+(u.devices||0)+" aparelho(s)</div></div>";',
'   if(u.status==="pending")h+="<button class=\\"ok\\" data-ok=\\""+u.email+"\\">Aprovar</button>";',
'   (u.profiles||[]).forEach(function(pf){h+="<div class=\\"meta\\">perfil: "+pf.name+(pf.kids?" (kids)":"")+" <button class=\\"rm\\" data-zp=\\""+u.email+"|"+pf.id+"\\">zerar senha</button></div>"});',
'   h+="<div class=\\"meta\\"><input data-np=\\""+u.email+"\\" placeholder=\\"novo perfil\\" style=\\"width:110px\\"> <button class=\\"ok\\" data-ap=\\""+u.email+"\\">criar perfil</button></div>";',
'   h+="<button class=\\"rm\\" data-rm=\\""+u.email+"\\">Remover</button></div>"',
'  });',
'  el("lista").innerHTML=h;',
'  [].slice.call(document.querySelectorAll("[data-ok]")).forEach(function(b){b.onclick=function(){',
'   api("/api/admin/approve",{body:{email:b.getAttribute("data-ok")}}).then(function(){msg("m2","Aprovado.","bom");carregar()}).catch(function(e){msg("m2","Nao aprovou: "+e.message,"erro")})}});',
'  [].slice.call(document.querySelectorAll("[data-zp]")).forEach(function(b){b.onclick=function(){',
'   var v=b.getAttribute("data-zp").split("|");',
'   api("/api/admin/pinreset",{body:{email:v[0],profileId:v[1]}}).then(function(){msg("m2","Senha do perfil zerada: no proximo acesso a pessoa escolhe outra.","bom");carregar()}).catch(function(e){msg("m2","Nao zerou: "+e.message,"erro")})}});',
'  [].slice.call(document.querySelectorAll("[data-ap]")).forEach(function(b){b.onclick=function(){',
'   var m=b.getAttribute("data-ap"),i=document.querySelector("[data-np=\\""+m+"\\"]"),nome=(i&&i.value||"").trim();',
'   if(!nome){msg("m2","Escreva o nome do perfil.","erro");return}',
'   api("/api/admin/profiles",{body:{email:m,add:[{name:nome}]}}).then(function(){msg("m2","Perfil criado: ele aparece no aparelho da pessoa na proxima sincronizacao.","bom");carregar()}).catch(function(e){msg("m2","Nao criou: "+e.message,"erro")})}});',
'  [].slice.call(document.querySelectorAll("[data-rm]")).forEach(function(b){b.onclick=function(){',
'   if(!confirm("Remover a conta "+b.getAttribute("data-rm")+"? Os dados sincronizados dela somem."))return;',
'   api("/api/admin/users/"+encodeURIComponent(b.getAttribute("data-rm")),{method:"DELETE"}).then(function(){msg("m2","Conta removida.","bom");carregar()}).catch(function(e){msg("m2","Nao removeu: "+e.message,"erro")})}})',
' }).catch(function(e){msg("m2",e.status===403?"Essa conta nao e admin.":"Nao carregou: "+e.message,"erro")})}',
'el("go").onclick=entrar;el("at").onclick=carregar;',
'el("abrirBoot").onclick=function(ev){ev.preventDefault();var b=el("bootBox");b.className=b.className==="hide"?"":"hide"};',
'el("bgo").onclick=function(){var mail=(el("be").value||"").trim().toLowerCase(),cod=(el("bc").value||"").trim(),pass=el("bp").value||"";',
' if(!mail||cod.length<8||pass.length<6){msg("m3","Preencha o e-mail, o codigo e uma senha de 6 ou mais.","erro");return}',
' msg("m3","Criando...","");',
' verifier(pass,mail).then(function(v){return api("/api/admin/claim",{body:{email:mail,boot:cod,auth:v,device:"Dono"}})}).then(function(r){',
'  TOK=r.token;sessionStorage.setItem("sinaladm",TOK);el("login").className="hide";el("painel").className="";carregar()',
' }).catch(function(e){msg("m3",e.message==="codigo"?"Codigo do rele nao confere.":e.message==="email_admin"?"Esse e-mail nao e o do dono no rele.":"Nao deu: "+e.message,"erro")})};',
'el("sair").onclick=function(){TOK="";sessionStorage.removeItem("sinaladm");el("painel").className="hide";el("login").className="";msg("m1","","")};',
'el("p").addEventListener("keydown",function(e){if(e.key==="Enter")entrar()});',
'if(TOK){el("login").className="hide";el("painel").className="";carregar()}',
'</script></body></html>'
].join('');

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    const KV = env.SINAL_KV;
    let body = {};
    /* 1.9.178 (ele: "nao consegui baixar: http500"): o corpo do POST era lido aqui com
       req.json() e a rota /os/ tentava ler o mesmo corpo de novo com req.text(), o que
       estoura "Body has already been used" e virava 500 na hora de baixar a legenda.
       Agora o texto cru fica guardado e a rota /os/ repassa exatamente esses bytes. */
    let rawBody = '';
    if (req.method === 'POST' || req.method === 'PUT') {
      try { rawBody = await req.text(); } catch (e) { rawBody = ''; }
      try { body = rawBody ? JSON.parse(rawBody) : {}; } catch (e) { body = {}; }
    }
    const token = (req.headers.get('authorization') || '').replace(/^Bearer\s+/i, '');
    const sess = token ? await KV.get('tok:' + token, 'json') : null;
    let auth = sess ? { token, ...sess } : null;
    /* 1.9.161: se a conta foi removida, a sessao dela morre na hora (a lista do KV
       pode demorar alguns segundos, entao conferimos a conta, nao so o token). */
    if (auth) {
      const dono = await KV.get('user:' + auth.u, 'json');
      if (!dono) { try { await KV.delete('tok:' + token); } catch (e) {} auth = null; }
    }

    try {
      if (p === '/api/signup' && req.method === 'POST') {
        const u = String(body.email || '').toLowerCase().trim();
        const a = String(body.auth || '');
        if (!mailOK(u)) return json(400, { error: 'email_invalido' });
        if (mailTemporario(u, env)) return json(400, { error: 'email_temporario' });
        if (!authOK(a)) return json(400, { error: 'senha_curta' });
        /* conta de teste antiga (sem v) e refeita do zero, senao ficaria presa para sempre */
        const ex = await KV.get('user:' + u, 'json');
        if (ex && ex.v) return json(409, { error: 'usuario_existe' });
        if (await rateHit(KV, 'sip:' + (req.headers.get('cf-connecting-ip') || 'x'), 3600) > 30) return json(429, { error: 'muitas_tentativas' });
        const salt = newSalt();
        const adm = isAdmin(env, u);
        const status = (adm || !approvalOn(env)) ? 'active' : 'pending';
        /* 1.9.162: codigo de recuperacao. O aparelho manda so o verificador do codigo e
           a chave da conta ja embrulhada com ele; o servidor nao consegue abrir nada. */
        const rec = String(body.recAuth || '');
        const recSalt = newSalt();
        const extra = authOK(rec) ? { recSalt, recHash: await pbkdf2(rec, recSalt), recWrap: String(body.recWrap || '').slice(0, 2000) } : {};
        await KV.put('user:' + u, JSON.stringify({ v: 2, salt, hash: await pbkdf2(a, salt), created: Date.now(), status, ...extra }));
        /* pendente nao recebe sessao: sem token nao entra e nao sincroniza */
        if (status === 'pending') return json(200, { user: u, pending: true, v: 2 });
        const s = await newSession(KV, u, body.device);
        return json(200, { token: s.token, user: u, device: s.device, v: 2, admin: adm });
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
        if (stOf(usr) === 'pending') return json(403, { error: 'pendente' });
        const s = await newSession(KV, u, body.device);
        return json(200, { token: s.token, user: u, device: s.device, v: 2, admin: isAdmin(env, u) });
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
      /* 1.9.164: o celular (sem estar logado) manda e-mail, senha verificada e a chave
         embrulhada para a TV que esta esperando. */
      /* 1.9.165: o celular avisa a TV o que aconteceu (conta criada, esperando aprovacao) */
      if (p === '/api/pair/state' && req.method === 'POST') {
        const pt = String(body.pairToken || '');
        const stt = String(body.state || '').slice(0, 20);
        if (!pt || !stt) return json(400, { error: 'dados' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        if (!rateMem(ip, 30, 'pairstate')) return json(429, { error: 'muitas' });
        const k = 'pair:' + pt;
        const pr = await KV.get(k, 'json');
        if (!pr || pr.exp < Date.now()) return json(404, { error: 'codigo_invalido' });
        pr.state = stt;
        pr.stateEmail = String(body.email || '').toLowerCase().slice(0, 120);
        await KV.put(k, JSON.stringify(pr), { expirationTtl: 900 });
        return json(200, { ok: true });
      }
      if (p === '/api/pair/login' && req.method === 'POST') {
        const pt = String(body.pairToken || '');
        const u = String(body.email || '').toLowerCase().trim();
        const a = String(body.auth || '');
        if (!pt || !mailOK(u) || !authOK(a)) return json(400, { error: 'dados' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        if (!rateMem(ip, 20, 'pairlog')) return json(429, { error: 'muitas' });
        const k = 'pair:' + pt;
        const pr = await KV.get(k, 'json');
        if (!pr || pr.exp < Date.now()) return json(404, { error: 'codigo_invalido' });
        if (await ratePeek(KV, 'lemail:' + u) >= 5) return json(429, { error: 'muitas_tentativas' });
        const usr = await KV.get('user:' + u, 'json');
        if (!usr || !usr.v) return json(401, { error: 'nao_encontrado' });
        if (await pbkdf2(a, usr.salt) !== usr.hash) {
          await rateHit(KV, 'lemail:' + u, 900);
          return json(401, { error: 'senha_errada' });
        }
        if (stOf(usr) === 'pending') return json(403, { error: 'pendente' });
        pr.claimed = { wrapped: String(body.wrapped || '').slice(0, 4000), by: u, at: Date.now() };
        await KV.put(k, JSON.stringify(pr), { expirationTtl: 900 });
        return json(200, { ok: true });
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
        if (!pr.claimed) return json(200, pr.state ? { status: 'state', state: pr.state, email: pr.stateEmail || '' } : { status: 'pending' });
        await KV.delete(k);
        if (p === '/api/list/poll') return json(200, { status: 'ok', wrapped: pr.claimed.wrapped });
        const s = await newSession(KV, pr.claimed.by, 'TV');
        return json(200, { status: 'ok', token: s.token, user: pr.claimed.by, device: s.device, wrapped: pr.claimed.wrapped });
      }
      if (p === '/api/data' && req.method === 'GET') {
        /* 1.9.162: durante a recuperacao o token de recuperacao pode LER o pacote
           (so ler: escrever so pelo /api/recover/finish). */
        if (!auth) {
          const rr = token ? await KV.get('rtok:' + token, 'json') : null;
          if (rr) {
            const dr = (await KV.get('data:' + rr.u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
            return json(200, dr);
          }
          return json(401, { error: 'sem_sessao' });
        }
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
      if (p === '/api/me') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const me = await KV.get('user:' + auth.u, 'json');
        return json(200, { user: auth.u, admin: isAdmin(env, auth.u), status: stOf(me), rec: !!(me && me.recHash),
          pinReset: (me && Array.isArray(me.pinReset)) ? me.pinReset : [],
          adminProfiles: (me && Array.isArray(me.adminProfiles)) ? me.adminProfiles : [],
          adminProfilesRev: (me && me.adminProfilesRev) || 0 });
      }
      /* 1.9.162: o aparelho publica so o indice dos perfis (id, nome, kids) para o admin
         poder escolher qual zerar. Nada de lista, favorito ou historico. */
      if (p === '/api/profiles/index' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const usr = await KV.get('user:' + auth.u, 'json');
        if (!usr) return json(401, { error: 'sem_sessao' });
        const src = Array.isArray(body.profiles) ? body.profiles.slice(0, 30) : [];
        usr.profiles = src.map(x => ({ id: String((x && x.id) || '').slice(0, 40), name: String((x && x.name) || '').slice(0, 40), kids: !!(x && x.kids) }));
        await KV.put('user:' + auth.u, JSON.stringify(usr));
        return json(200, { ok: true, count: usr.profiles.length });
      }
      /* o aparelho avisa que ja zerou o PIN destes perfis */
      if (p === '/api/pinreset/ack' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const usr = await KV.get('user:' + auth.u, 'json');
        if (!usr) return json(401, { error: 'sem_sessao' });
        const ids = Array.isArray(body.ids) ? body.ids.map(String) : [];
        usr.pinReset = body.all ? [] : (Array.isArray(usr.pinReset) ? usr.pinReset : []).filter(x => x !== '*' && ids.indexOf(x) < 0);
        await KV.put('user:' + auth.u, JSON.stringify(usr));
        return json(200, { ok: true, pinReset: usr.pinReset });
      }
      /* primeiro acesso do dono: exige o codigo do rele (secret ADMIN_BOOT).
         Serve para criar a conta admin sem que ninguem possa chegar antes, e tambem
         para recuperar a conta se ela for apagada ou tomada. Encerra as sessoes antigas. */
      if (p === '/api/admin/claim' && req.method === 'POST') {
        const u = adminMail(env);
        const want = String(env.ADMIN_BOOT || '');
        if (!u) return json(503, { error: 'sem_admin' });
        if (String(body.email || '').toLowerCase().trim() !== u) return json(403, { error: 'email_admin' });
        if (!want || String(body.boot || '').trim() !== want) return json(403, { error: 'codigo' });
        if (!rateMem(req.headers.get('cf-connecting-ip') || 'x', 20, 'claim')) return json(429, { error: 'muitas' });
        if (!authOK(String(body.auth || ''))) return json(400, { error: 'senha_curta' });
        const salt = newSalt();
        const cur = (await KV.get('user:' + u, 'json')) || {};
        await KV.put('user:' + u, JSON.stringify({ v: 2, salt, hash: await pbkdf2(String(body.auth), salt), created: cur.created || Date.now(), status: 'active', claimed: Date.now() }));
        const toks = await KV.list({ prefix: 'tok:', limit: 1000 });
        for (const k of toks.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.u === u) await KV.delete(k.name);
        }
        const s = await newSession(KV, u, body.device || 'Dono');
        return json(200, { token: s.token, user: u, device: s.device, v: 2, admin: true });
      }
      /* ---------- codigo de recuperacao de senha (1.9.162) ---------- */
      if (p === '/api/recover/setup' && req.method === 'POST') {
        if (!auth) return json(401, { error: 'sem_sessao' });
        const rec = String(body.recAuth || '');
        if (!authOK(rec)) return json(400, { error: 'codigo_fraco' });
        const usr = await KV.get('user:' + auth.u, 'json');
        if (!usr) return json(401, { error: 'sem_sessao' });
        const recSalt = newSalt();
        usr.recSalt = recSalt;
        usr.recHash = await pbkdf2(rec, recSalt);
        usr.recWrap = String(body.recWrap || '').slice(0, 2000);
        usr.recAt = Date.now();
        await KV.put('user:' + auth.u, JSON.stringify(usr));
        return json(200, { ok: true });
      }
      if (p === '/api/recover/begin' && req.method === 'POST') {
        const u = String(body.email || '').toLowerCase().trim();
        const rec = String(body.recAuth || '');
        if (!mailOK(u) || !authOK(rec)) return json(400, { error: 'dados' });
        if (!rateMem(req.headers.get('cf-connecting-ip') || 'x', 20, 'rec')) return json(429, { error: 'muitas' });
        if (await ratePeek(KV, 'rrec:' + u) >= 10) return json(429, { error: 'muitas_tentativas' });
        const usr = await KV.get('user:' + u, 'json');
        if (!usr || !usr.recHash) return json(404, { error: 'sem_codigo' });
        if (stOf(usr) === 'pending') return json(403, { error: 'pendente' });
        if (await pbkdf2(rec, usr.recSalt) !== usr.recHash) {
          await rateHit(KV, 'rrec:' + u, 900);
          return json(401, { error: 'codigo_errado' });
        }
        const rt = rand(40);
        await KV.put('rtok:' + rt, JSON.stringify({ u, created: Date.now() }), { expirationTtl: 600 });
        return json(200, { token: rt, recWrap: usr.recWrap || '' });
      }
      if (p === '/api/recover/finish' && req.method === 'POST') {
        const rt = String(body.rtoken || '');
        const rr = rt ? await KV.get('rtok:' + rt, 'json') : null;
        if (!rr) return json(401, { error: 'sem_recuperacao' });
        const u = rr.u;
        const na = String(body.newAuth || '');
        if (!authOK(na)) return json(400, { error: 'senha_curta' });
        const usr = await KV.get('user:' + u, 'json');
        if (!usr) return json(401, { error: 'sem_recuperacao' });
        const blob = String(body.blob || '');
        if (blob.length > MAX_BLOB) return json(413, { error: 'grande' });
        const cur = (await KV.get('data:' + u, 'json')) || { rev: 0, blob: '', updatedAt: 0 };
        if (Number(body.rev) !== cur.rev) return json(409, { error: 'conflito', rev: cur.rev });
        const nx = { rev: cur.rev + 1, blob, updatedAt: Date.now() };
        await KV.put('data:' + u, JSON.stringify(nx));
        const salt = newSalt();
        usr.salt = salt;
        usr.hash = await pbkdf2(na, salt);
        usr.changed = Date.now();
        if (body.recWrap) usr.recWrap = String(body.recWrap).slice(0, 2000);
        await KV.put('user:' + u, JSON.stringify(usr));
        /* senha nova = chave nova: derruba as sessoes antigas */
        const toks = await KV.list({ prefix: 'tok:', limit: 1000 });
        for (const k of toks.keys) {
          const v = await KV.get(k.name, 'json');
          if (v && v.u === u) await KV.delete(k.name);
        }
        await KV.delete('rtok:' + rt);
        await KV.delete('rl:rrec:' + u);
        const s2 = await newSession(KV, u, body.device || 'Aparelho');
        return json(200, { token: s2.token, user: u, device: s2.device, rev: nx.rev, v: 2, admin: isAdmin(env, u) });
      }
      /* ---------- rotas de administracao (so a conta admin) ---------- */
      if (p === '/api/admin' || p.startsWith('/api/admin/')) {
        if (!auth) return json(401, { error: 'sem_sessao' });
        if (!isAdmin(env, auth.u)) return json(403, { error: 'sem_permissao' });
        if (!rateMem(req.headers.get('cf-connecting-ip') || 'x', 180, 'adm')) return json(429, { error: 'muitas' });
        if (p === '/api/admin/users' && req.method === 'GET') {
          const dev = await devicesByUser(KV);
          return json(200, { users: await listUsers(KV, dev) });
        }
        if (p === '/api/admin/registrations') {
          const since = Number(url.searchParams.get('since') || 0);
          const dev = await devicesByUser(KV);
          const all = await listUsers(KV, dev);
          return json(200, {
            pending: all.filter(x => x.status === 'pending'),
            recent: since ? all.filter(x => (x.created || 0) > since) : all.slice(0, 20),
            total: all.length,
            now: Date.now()
          });
        }
        if (p === '/api/admin/profiles' && req.method === 'POST') {
          const u = String(body.email || '').toLowerCase().trim();
          const usr = await KV.get('user:' + u, 'json');
          if (!usr) return json(404, { error: 'nao_encontrado' });
          const add = Array.isArray(body.add) ? body.add.slice(0, 20) : [];
          const cur = Array.isArray(usr.adminProfiles) ? usr.adminProfiles : [];
          let n = 0;
          for (const x of add) {
            const name = String((x && x.name) || '').trim().slice(0, 24);
            if (!name) continue;
            cur.push({ id: 'ad' + rand(6).toLowerCase(), name, kids: !!(x && x.kids), at: Date.now() });
            n++;
          }
          usr.adminProfiles = cur.slice(0, 30);
          usr.adminProfilesRev = (usr.adminProfilesRev || 0) + 1;
          await KV.put('user:' + u, JSON.stringify(usr));
          return json(200, { ok: true, criados: n, profiles: usr.adminProfiles, rev: usr.adminProfilesRev });
        }
        if (p === '/api/admin/pinreset' && req.method === 'POST') {
          const u = String(body.email || '').toLowerCase().trim();
          const usr = await KV.get('user:' + u, 'json');
          if (!usr) return json(404, { error: 'nao_encontrado' });
          const cur = Array.isArray(usr.pinReset) ? usr.pinReset : [];
          if (body.all) usr.pinReset = ['*'];
          else {
            const id = String(body.profileId || '').slice(0, 40);
            if (!id) return json(400, { error: 'perfil' });
            if (cur.indexOf(id) < 0 && cur.indexOf('*') < 0) cur.push(id);
            usr.pinReset = cur;
          }
          await KV.put('user:' + u, JSON.stringify(usr));
          return json(200, { ok: true, email: u, pinReset: usr.pinReset });
        }
        if (p === '/api/admin/approve' && req.method === 'POST') {
          const u = String(body.email || '').toLowerCase().trim();
          const usr = await KV.get('user:' + u, 'json');
          if (!usr) return json(404, { error: 'nao_encontrado' });
          usr.status = 'active'; usr.approvedAt = Date.now();
          await KV.put('user:' + u, JSON.stringify(usr));
          return json(200, { ok: true, user: u });
        }
        if (p.startsWith('/api/admin/users/') && req.method === 'DELETE') {
          const u = decodeURIComponent(p.slice('/api/admin/users/'.length)).toLowerCase().trim();
          if (!u) return json(400, { error: 'sem_email' });
          if (isAdmin(env, u)) return json(400, { error: 'nao_pode_admin' });
          await KV.delete('user:' + u);
          await KV.delete('data:' + u);
          let n = 0;
          const toks = await KV.list({ prefix: 'tok:', limit: 1000 });
          for (const k of toks.keys) {
            const v = await KV.get(k.name, 'json');
            if (v && v.u === u) { await KV.delete(k.name); n++; }
          }
          return json(200, { ok: true, user: u, devices: n });
        }
        return json(404, { error: 'rota' });
      }
      if (p === '/tv' || p === '/tv/') {
        return new Response(TV_HTML, { headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex, nofollow',
          'access-control-allow-origin': '*'
        } });
      }
      if (p === '/admin' || p === '/admin/') {
        return new Response(ADMIN_HTML, { headers: {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          'x-robots-tag': 'noindex, nofollow',
          'access-control-allow-origin': '*'
        } });
      }
      /* ---------------- imagem do TMDB pelo rele (1.9.195) --------------
         As series da lista dele nao trazem tvg-logo: a capa vem do TMDB. Se o provedor
         dele bloquear/derrubar o image.tmdb.org, o cartao pede a mesma imagem por aqui. */
      if (p.startsWith('/img/')) {
        if (req.method !== 'GET' && req.method !== 'HEAD') return json(405, { error: 'metodo' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        const path = p.slice(5);
        if (!/^t\/p\/(w\d+|h\d+|original)\/[A-Za-z0-9]+\.(jpg|jpeg|png|webp)$/.test(path)) return json(404, { error: 'caminho' });
        const peekImg = await cachePeek(env, 'img', path, 'https://image.tmdb.org/' + path);
        if (peekImg) return withCors(peekImg);
        if (!rateMem(ip, 900, 'img')) return json(429, { error: 'muitas' });
        return cached(env, req, 'img', path, 'https://image.tmdb.org/' + path, 604800, {});
      }
      /* ---------------- mapa de notas do TMDB (1.9.198) ----------------
         Ele pediu: "ordem dos filmes e series pela classificacao do TMDB". O app pede
         este mapa uma vez por dia, em segundo plano, e ordena na propria tela. Baixa
         algumas paginas dos mais bem avaliados (pt-BR) e devolve titulo -> nota. */
      if (p === '/top/map' || p.startsWith('/top/map')) {
        if (req.method !== 'GET' && req.method !== 'HEAD') return json(405, { error: 'metodo' });
        if (!env.TMDB_KEY) return json(503, { error: 'sem_chave' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        const type = url.searchParams.get('type') === 'movie' ? 'movie' : 'tv';
        const pages = Math.min(120, Math.max(10, parseInt(url.searchParams.get('pages') || '60', 10) || 60));
        const peekTop = await cachePeek(env, 'topmap', type + '-' + pages, 'https://top.local/' + type);
        if (peekTop) return withCors(peekTop);
        if (!rateMem(ip, 8, 'topmap')) return json(429, { error: 'muitas' });
        const kT = String(env.TMDB_KEY || '');
        const jwt = /^eyJ[\w-]*\.[\w-]+\./.test(kT);
        const hT = {};
        if (jwt) hT.authorization = 'Bearer ' + kT;
        const apiBase = 'https://api.themoviedb.org/3/discover/' + type +
          '?sort_by=vote_average.desc&vote_count.gte=20&include_adult=false&language=pt-BR&page=';
        const norm = s => String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9 ]+/g, ' ').replace(/\s+/g, ' ').trim();
        const map = {};
        for (let pg = 1; pg <= pages; pg += 6) {
          const lote = [];
          for (let q = pg; q < pg + 6 && q <= pages; q++) lote.push(q);
          const rs = await Promise.all(lote.map(async q => {
            try {
              const u = apiBase + q + (jwt ? '' : '&api_key=' + encodeURIComponent(kT));
              const r = await fetch(u, { headers: hT });
              if (!r.ok) return [];
              const j = await r.json();
              return (j && j.results) || [];
            } catch (e) { return []; }
          }));
          for (const arr of rs) {
            for (const it of arr) {
              const v = (typeof it.vote_average === 'number') ? it.vote_average : 0;
              if (!v) continue;
              const rv = Math.round(v * 10) / 10;
              for (const nm of [it.name, it.title, it.original_name, it.original_title]) {
                const k2 = norm(nm);
                if (k2 && !(map[k2] >= rv)) map[k2] = rv;
              }
            }
          }
        }
        const body = JSON.stringify({ type: type, n: Object.keys(map).length, map: map });
        const out = new Response(body, { status: 200, headers: { 'content-type': 'application/json', 'cache-control': 'public, max-age=86400', 'access-control-allow-origin': '*' } });
        try { if (typeof caches !== 'undefined' && caches.default) await caches.default.put(cacheKeyOf(env, 'topmap', type + '-' + pages, 'https://top.local/' + type), out.clone()); } catch (e) {}
        return withCors(out);
      }
      /* ---------------- repasse do TMDB e do OpenSubtitles (1.9.160) ----------------
         As chaves ficam aqui como secrets (TMDB_KEY, OPENSUBS_KEY) e nunca vao para
         o site nem para o APK. Nada e registrado em log: o limite e so um contador
         por IP na memoria do Worker, que zera sozinho a cada minuto. */
      if (p === '/tmdb/' || p.startsWith('/tmdb/')) {
        if (req.method !== 'GET' && req.method !== 'HEAD') return json(405, { error: 'metodo' });
        const path = p.slice(6);
        if (!TMDB_OK.some(r => r.test(path))) return json(404, { error: 'caminho' });
        if (!env.TMDB_KEY) return json(503, { error: 'sem_chave' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        const u = new URL('https://api.themoviedb.org/3/' + path);
        url.searchParams.forEach((v, k) => { if (k !== 'api_key') u.searchParams.set(k, v); });
        if (!u.searchParams.get('language')) u.searchParams.set('language', 'pt-BR');
        /* aceita os dois formatos do TMDB: a chave v3 (vai no api_key) e o token
           de leitura v4, que e um JWT e vai no cabecalho Authorization. */
        const kT = String(env.TMDB_KEY || '');
        const jwt = /^eyJ[\w-]*\.[\w-]+\./.test(kT);
        const hT = {};
        if (jwt) hT.authorization = 'Bearer ' + kT;
        else u.searchParams.set('api_key', kT);
        /* 1.9.195 (ele: "nas series muitas capas nao abrem"): o limite por IP vinha
           ANTES do cache, entao navegar rapido pelas series dava 429 e a capa nao
           entrava, mesmo com a resposta ja guardada. Agora o que esta guardado sai
           do cache sem contar, e o teto subiu de 240 para 600 por minuto. */
        const peek = await cachePeek(env, 'tmdb', path, u.toString());
        if (peek) return withCors(peek);
        if (!rateMem(ip, 600, 'tmdb')) return json(429, { error: 'muitas' });
        const ttl = /^(search|discover|trending|find)/.test(path) ? 21600 : 86400;
        return cached(env, req, 'tmdb', path, u.toString(), ttl, hT);
      }
      if (p === '/os/' || p.startsWith('/os/')) {
        const path = p.slice(4);
        if (!OS_OK.some(r => r.test(path))) return json(404, { error: 'caminho' });
        if (!env.OPENSUBS_KEY) return json(503, { error: 'sem_chave' });
        if (req.method !== 'POST' && req.method !== 'GET') return json(405, { error: 'metodo' });
        const ip = req.headers.get('cf-connecting-ip') || 'x';
        if (!rateMem(ip, 120, 'os')) return json(429, { error: 'muitas' });
        const u = new URL('https://api.opensubtitles.com/api/v1/' + path);
        url.searchParams.forEach((v, k) => { if (k !== 'api_key') u.searchParams.set(k, v); });
        const h = { 'Api-Key': env.OPENSUBS_KEY, 'User-Agent': 'Sinal 1.9.160', 'Content-Type': 'application/json', 'Accept': 'application/json' };
        if (req.method === 'POST') {
          return fetch(u.toString(), { method: 'POST', headers: h, body: rawBody || '{}' }).then(r => withCors(r));
        }
        return cached(env, req, 'os', path, u.toString(), 3600, h);
      }
      return json(404, { error: 'rota' });
    } catch (e) {
      return json(500, { error: String(e && e.message || e) });
    }
  }
};
