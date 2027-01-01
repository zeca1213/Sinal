/* Injeta as chaves de API (vindas dos secrets do GitHub) no index.html publicado.
   O repositorio NAO guarda as chaves: elas so existem no site gerado. */
import fs from 'node:fs';
const file = new URL('../index.html', import.meta.url).pathname;
const tmdb = process.env.TMDB_KEY || '';
const subs = process.env.OPENSUBS_KEY || '';
let s = fs.readFileSync(file, 'utf8');
const before = s;
s = s.replace(/var TMDB_KEY\s*=\s*'[^']*';/, "var TMDB_KEY = '" + tmdb + "';");
s = s.replace(/var OPENSUBS_KEY\s*=\s*'[^']*';/, "var OPENSUBS_KEY = '" + subs + "';");
fs.writeFileSync(file, s);
if (s === before && (tmdb || subs)) {
  console.error('AVISO: nenhuma chave foi injetada (padrao nao encontrado).');
  process.exit(1);
}
console.log('chaves injetadas:', tmdb ? 'TMDB ok' : 'TMDB vazia', subs ? '| OpenSubtitles ok' : '| OpenSubtitles vazia');
