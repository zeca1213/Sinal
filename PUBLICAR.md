# Publicar o Sinal no GitHub (passo a passo)

O que isto resolve: o site passa a ter **endereco fixo** (nao vence toda semana) e o QR Code
para carregar a lista passa a apontar sempre para o mesmo lugar.

## 1. Criar a conta (voce faz, 3 minutos)

1. Abra https://github.com/signup
2. E-mail: **Zeca1213@hotmail.com**
3. Escolha o **nome de usuario** (ex.: `zeca1213` ou `josejunior`) - ele aparece no endereco.
4. Crie a senha voce mesmo. **Nao precisa me mandar a senha.**
5. O GitHub manda um **codigo de 6 digitos** para o Hotmail: abra o e-mail e confirme.
6. (Recomendado) Ative a verificacao em duas etapas em Settings > Password and authentication.

Depois disso me diga so o **nome de usuario** escolhido.

## 2. Decidir o tipo de repositorio

- **Publico (gratis)** - o codigo do app fica visivel para qualquer pessoa. E o unico jeito de
  usar o GitHub Pages de graca.
- **Privado** - o codigo fica fechado, mas o Pages exige o plano pago (US$ 4/mes).

As chaves de API (TMDB e legendas) NAO ficam no repositorio em nenhum dos dois casos: elas
entram na hora de publicar, por um cofre do GitHub (Secrets).

## 3. Me dar acesso para publicar (um dos dois caminhos)

**Caminho A (recomendado): token**
1. GitHub > foto > Settings > Developer settings > Personal access tokens > **Fine-grained tokens**
2. Generate new token: nome `sinal`, validade 1 ano, Repository access: All repositories (ou o
   repositorio `sinal`), permissoes: **Contents: Read and write** e **Pages: Read and write**.
3. Copie o token e salve no link de cofre que eu mandar (nunca no WhatsApp).

**Caminho B: voce cria o repositorio**
1. github.com/new > nome `sinal` > Public > Create repository.
2. Me avisa; eu envio os arquivos e voce sobe pela tela "uploading an existing file".

## 4. Depois que a conta existir (eu faco)

- Crio o repositorio com a estrutura pronta (index.html, workflow de publicacao, README).
- Guardo as duas chaves nos Secrets e ligo o GitHub Pages.
- Confiro o endereco final: `https://SEU-USUARIO.github.io/sinal/`.

## 5. QR Code para carregar a lista (precisa de uma pecinha a mais)

O QR que a TV mostra precisa de uma **ponte** entre o celular e a TV: o celular le o QR, abre a
pagina, voce cola o link da lista, e a TV recebe. Isso nao roda dentro do GitHub Pages (ele so
entrega paginas, nao guarda recado). A ponte e um **Cloudflare Worker** gratuito (nao pede
cartao), com o codigo que ja esta escrito aqui no projeto.

Sem a ponte, o caminho continua o de hoje: adicionar a lista pela tela de Listas (colando o
link ou por arquivo .m3u).

---

# Decidido: repositorio publico + QR com rele na Cloudflare

## 6. Rele do QR (Cloudflare Worker) - voce faz, 10 minutos

O codigo esta em `worker/worker.js` (dentro deste mesmo repositorio). O guia completo esta em
`worker/COMO-PUBLICAR.md`. Resumo:

1. Conta gratis em https://dash.cloudflare.com/sign-up (nao pede cartao). Pode usar o mesmo e-mail.
2. Workers & Pages > Create > Workers > Start with Hello World > nome `sinal-sync` > Deploy.
3. Edit code > apagar tudo > colar `worker/worker.js` inteiro > Deploy.
4. Storage & Databases > KV > Create namespace > nome `SINAL_KV`.
5. No Worker: Settings > Bindings > Add > KV namespace. Variable name `SINAL_KV`, KV namespace `SINAL_KV` > Deploy.
6. Me manda a URL do Worker (algo como `https://sinal-sync.SEU-NOME.workers.dev`).

Teste rapido: abrir `<url>/api/data` no navegador deve responder `{"error":"sem_sessao"}`.

## 7. O que eu faco quando tiver a URL e o nome de usuario

- Ligo o app nas duas pontas: endereco do Worker (QR e sincronizacao) e endereco do Pages (site fixo).
- Publico o repositorio, ligo o GitHub Pages e confiro o endereco final.
- Gero o QR de teste apontando para o endereco fixo e mando a foto.
