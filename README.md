# Sinal

Player de IPTV (lista M3U / Xtream do proprio usuario) em uma pagina unica, feita para
navegador de TV e celular. Este repositorio publica o site pelo GitHub Pages, num endereco fixo.

## O que tem aqui

- `index.html` - o app inteiro (HTML + CSS + JS numa pagina so, bibliotecas locais embutidas).
- `tools/inject-keys.mjs` - injeta as chaves de API no momento da publicacao.
- `.github/workflows/pages.yml` - publica o site a cada envio para a branch `main`.

## Chaves de API

O repositorio NAO guarda chaves. Elas ficam em **Settings > Secrets and variables > Actions**:

- `TMDB_KEY` - chave da API do TMDB (cartazes, sinopses, tendencias).
- `OPENSUBS_KEY` - chave da API do OpenSubtitles (legendas).

Sem elas o app funciona, mas sem cartazes/sinopses e sem busca de legendas.

## Como atualizar

1. Troque o `index.html` pela versao nova.
2. Envie para a branch `main`.
3. O workflow publica sozinho; o endereco continua o mesmo.

## Endereco

Depois de ativar o Pages (Settings > Pages > Source: GitHub Actions), o site fica em
`https://SEU-USUARIO.github.io/sinal/`.
