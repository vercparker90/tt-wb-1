/**
 * Собирает dist/ из двух независимых папок:
 *   sites/black/  ->  dist/            (корень домена)
 *   sites/white/  ->  dist/<WHITE_DIR>/ (белая версия)
 *
 * Плюс генерирует robots.txt с запретом на белую папку.
 *
 *   node scripts/build.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function whiteDirFromConfig() {
  const file = path.join(root, 'wrangler.toml');
  const toml = fs.readFileSync(file, 'utf8');
  const m = toml.match(/^\s*WHITE_DIR\s*=\s*"([^"]+)"/m);
  if (!m) throw new Error('WHITE_DIR не найден в wrangler.toml');

  const dir = m[1].trim().replace(/\/+$/, '');
  if (!/^\/[A-Za-z0-9_-]+$/.test(dir)) {
    throw new Error(`WHITE_DIR должен быть вида /_w9kf..., получено: ${dir}`);
  }
  return dir;
}

function count(dir) {
  let n = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    n += e.isDirectory() ? count(path.join(dir, e.name)) : 1;
  }
  return n;
}

const dist = path.join(root, 'dist');
const black = path.join(root, 'sites', 'black');
const white = path.join(root, 'sites', 'white');
const whiteDir = whiteDirFromConfig();
const whiteTarget = path.join(dist, whiteDir.slice(1));

for (const p of [black, white]) {
  if (!fs.existsSync(p)) throw new Error('нет папки ' + p);
}
if (!fs.existsSync(path.join(black, 'index.html'))) {
  throw new Error('sites/black/index.html обязателен');
}
if (!fs.existsSync(path.join(white, 'index.html'))) {
  throw new Error('sites/white/index.html обязателен');
}

fs.rmSync(dist, { recursive: true, force: true });
fs.cpSync(black, dist, { recursive: true });
fs.cpSync(white, whiteTarget, { recursive: true });

fs.writeFileSync(
  path.join(dist, 'robots.txt'),
  `User-agent: *\nAllow: /\nDisallow: ${whiteDir}/\n`,
  'utf8',
);

console.log(
  `build: чёрный -> dist/ (${count(dist) - count(whiteTarget) - 1} файлов), ` +
    `белый -> dist${whiteDir}/ (${count(whiteTarget)} файлов), robots.txt`,
);
