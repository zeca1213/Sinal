# Servidor de sincronização do Sinal (Cloudflare, plano grátis)

O app guarda listas e favoritos cifrados. Este Worker só guarda o texto cifrado: ele não consegue ler
as listas, os links nem as senhas dos provedores. Nenhum token precisa ser enviado por chat.

## Passo a passo (10 minutos)

1. Criar conta gratuita em https://dash.cloudflare.com/sign-up (não pede cartão).
2. No menu lateral, abrir **Workers & Pages** → **Create** → **Workers** → **Start with Hello World**.
3. Dar o nome `sinal-sync` → **Deploy**.
4. Clicar em **Edit code**, apagar o conteúdo e colar o arquivo `worker.js` inteiro → **Deploy**.
5. Voltar ao menu e abrir **Storage & Databases** → **KV** → **Create namespace** → nome `SINAL_KV` → **Add**.
6. No Worker `sinal-sync`: **Settings** → **Bindings** → **Add** → **KV namespace**:
   - Variable name: `SINAL_KV`
   - KV namespace: `SINAL_KV`
   → **Deploy**.
7. Copiar a URL do Worker, algo como `https://sinal-sync.algumacoisa.workers.dev`.

Pronto. É só me passar essa URL: eu ligo o app nela e publico a versão final.

## Testes rápidos (opcional)

Abrir no navegador: `<url>/api/data` deve responder `{"error":"sem_sessao"}`.
Isso confirma que o Worker está no ar e recusando acesso sem sessão.
