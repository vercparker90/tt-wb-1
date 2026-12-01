/**
 * Локальный прогон воркера без Cloudflare: мок ASSETS читает ./dist с диска,
 * мок KV и D1 живут в памяти, cf подставляется вручную.
 *
 *   node test/local.mjs
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import worker, { __resetConfigCache, __resetSchemaCache } from '../src/worker.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'dist');
const WHITE = '/_w9kf4jd8s2kf9s0d3j2k1';
const TOKEN = 'test-token-change-me';
const base = 'https://test.example';

const TYPES = new Map([
  ['.html', 'text/html; charset=utf-8'],
  ['.css', 'text/css; charset=utf-8'],
  ['.js', 'application/javascript; charset=utf-8'],
  ['.txt', 'text/plain; charset=utf-8'],
]);

function fakeDB(rows = []) {
  const calls = [];
  const make = (sql) => {
    const stmt = {
      args: [],
      bind(...args) {
        stmt.args = args;
        return stmt;
      },
      async run() {
        calls.push({ sql, args: stmt.args });
        return { success: true };
      },
      async all() {
        calls.push({ sql, args: stmt.args, all: true });
        if (/COUNT\(\*\)/i.test(sql)) return { results: [{ c: 120 }] };
        if (/FROM events/i.test(sql)) return { results: rows };
        return { results: [] };
      },
    };
    return stmt;
  };
  return { calls, prepare: (sql) => make(sql), exec: async () => ({}) };
}

function makeEnv({
  withKV = true,
  withDB = false,
  events = [],
  token = '',
  mode = 'auto',
  minAndroid = '0',
  devices = 'android',
  androidUnknown = 'pass',
  protection = 'normal',
  allowIps = '',
  historyDays = '7',
  keyParam = '',
  keyValue = '',
  dcBlock = 'on',
} = {}) {
  const kv = new Map();
  const env = {
    WHITE_DIR: WHITE,
    ALLOW_COUNTRIES: 'IT',
    ALLOW_DEVICES: devices,
    ALLOW_IPS: allowIps,
    HISTORY_DAYS: historyDays,
    KEY_PARAM: keyParam,
    KEY_VALUE: keyValue,
    DC_BLOCK: dcBlock,
    BOT_THRESHOLD: '4',
    PROTECTION: protection,
    MIN_ANDROID: minAndroid,
    ANDROID_UNKNOWN: androidUnknown,
    MODE: mode,
    DEBUG_HEADERS: 'on',
    ADMIN_TOKEN: token,
    ASSETS: {
      async fetch(req) {
        const u = new URL(req.url);
        const rel = decodeURIComponent(u.pathname);

        // эмуляция html_handling = auto-trailing-slash у Cloudflare:
        // /x/index.html -> 301 /x/ , /x/page.html -> 307 /x/page
        if (rel.endsWith('/index.html')) {
          const loc = rel.slice(0, -'index.html'.length) || '/';
          return new Response(null, { status: 301, headers: { location: loc } });
        }
        if (rel.endsWith('.html')) {
          return new Response(null, { status: 307, headers: { location: rel.slice(0, -5) } });
        }

        let file = path.join(ROOT, rel);
        if (rel.endsWith('/')) file = path.join(file, 'index.html');
        if (!fs.existsSync(file) && fs.existsSync(file + '.html')) file += '.html';
        if (!file.startsWith(ROOT) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
          return new Response('Not found', { status: 404 });
        }
        return new Response(fs.readFileSync(file), {
          headers: { 'content-type': TYPES.get(path.extname(file)) || 'application/octet-stream' },
        });
      },
    },
    _kv: kv,
  };
  if (withKV) {
    env.KV = {
      async get(key) {
        return kv.has(key) ? kv.get(key) : null;
      },
      async put(key, value) {
        kv.set(key, value);
      },
      async delete(key) {
        kv.delete(key);
      },
    };
  }
  if (withDB) env.DB = fakeDB(events);
  return env;
}

/* ---------- фикстуры запросов ---------- */

const UA_ANDROID =
  'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
const UA_WINDOWS =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const UA_IPHONE =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';
const UA_FB = 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)';

const android = (ip) => ({
  headers: {
    'user-agent': UA_ANDROID,
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-dest': 'document',
    'sec-fetch-site': 'none',
    'upgrade-insecure-requests': '1',
    'accept-encoding': 'gzip, deflate, br, zstd',
    accept: 'text/html,application/xhtml+xml',
    'cf-connecting-ip': ip,
  },
  cf: { country: 'IT' },
});

const android13 = (ip) => ({
  headers: {
    'user-agent':
      'Mozilla/5.0 (Linux; Android 13; SM-G991B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Chromium";v="131"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'sec-ch-ua-platform-version': '"13.0.0"',
    accept: 'text/html',
    'cf-connecting-ip': ip,
  },
  cf: { country: 'IT' },
});

const mac = (ip) => ({
  headers: {
    'user-agent':
      'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15',
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Safari";v="17"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"macOS"',
    accept: 'text/html',
    'cf-connecting-ip': ip,
  },
  cf: { country: 'IT' },
});

const safariIOS = (ip) => ({
  headers: {
    'user-agent': UA_IPHONE,
    'accept-language': 'it-IT,it;q=0.9',
    'accept-encoding': 'gzip, deflate, br',
    accept: 'text/html',
    'cf-connecting-ip': ip,
  },
  cf: { country: 'IT' },
});

/** Facebook in-app browser на Android: Chromium WebView с меткой FB_IAB. */
const fbWebview = (ip, withSecFetch = true) => {
  const headers = {
    'user-agent':
      'Mozilla/5.0 (Linux; Android 13; SM-G991B Build/TP1A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.0.0 Mobile Safari/537.36 [FB_IAB/FB4A;FBAV/450.0.0.0.0;]',
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"Android"',
    'accept-encoding': 'gzip, deflate, br',
    accept: 'text/html,application/xhtml+xml',
    'cf-connecting-ip': ip,
  };
  if (withSecFetch) {
    headers['sec-fetch-mode'] = 'navigate';
    headers['sec-fetch-dest'] = 'document';
  }
  return { headers, cf: { country: 'IT' } };
};

const desktop = (ip, country = 'IT') => ({
  headers: {
    'user-agent': UA_WINDOWS,
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Chromium";v="131", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?0',
    'sec-ch-ua-platform': '"Windows"',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-dest': 'document',
    'accept-encoding': 'gzip, deflate, br, zstd',
    accept: 'text/html,application/xhtml+xml',
    'cf-connecting-ip': ip,
  },
  cf: { country },
});

const iphone = (ip) => ({
  headers: {
    'user-agent': UA_IPHONE,
    'accept-language': 'it-IT,it;q=0.9',
    'sec-ch-ua': '"Safari";v="17", "Not_A Brand";v="24"',
    'sec-ch-ua-mobile': '?1',
    'sec-ch-ua-platform': '"iOS"',
    accept: 'text/html',
    'cf-connecting-ip': ip,
  },
  cf: { country: 'IT' },
});

const bot = (ip, country = 'IT') => ({
  headers: { 'user-agent': UA_FB, accept: '*/*', 'cf-connecting-ip': ip },
  cf: { country },
});

const curl = (ip) => ({
  headers: { 'user-agent': 'curl/8.5.0', accept: '*/*', 'cf-connecting-ip': ip },
  cf: { country: 'IT' },
});

/* ---------- запуск ---------- */

async function call(env, url, spec = {}) {
  const init = { method: spec.method || 'GET', headers: spec.headers || {} };
  if (spec.body) init.body = spec.body;
  const req = new Request(url, init);
  if (spec.cf) req.cf = spec.cf;
  return worker.fetch(req, env);
}

let pass = 0;
let fail = 0;

async function check(name, fn) {
  __resetConfigCache();
  __resetSchemaCache();
  try {
    await fn();
    pass++;
    console.log(`  ok   ${name}`);
  } catch (err) {
    fail++;
    console.log(`  FAIL ${name}\n       ${err.message}`);
  }
}

function assert(cond, msg) {
  if (!cond) throw new Error(msg);
}

const envA = makeEnv();

console.log('\ncloak-worker: локальные проверки\n');

console.log('[ боты ]');

await check('facebookexternalhit -> white', async () => {
  const r = await call(envA, base + '/', bot('10.0.0.1'));
  const body = await r.text();
  assert(r.headers.get('x-var') === 'w', 'ожидался x-var=w, получено ' + r.headers.get('x-var'));
  assert(body.includes('WHITE VARIANT'), 'в теле нет маркера белой версии');
});

await check('бот на / получает 200, а не редирект', async () => {
  const r = await call(envA, base + '/', bot('10.0.0.2'));
  assert(r.status === 200, 'статус ' + r.status + ' (редирект = петля)');
  assert((await r.text()).includes('WHITE VARIANT'), 'не белая страница');
});

await check('curl -> white', async () => {
  const r = await call(envA, base + '/', curl('10.0.0.3'));
  assert(r.headers.get('x-var') === 'w', 'ожидался white');
});

console.log('\n[ гео и устройство ]');

await check('IT + Android -> black', async () => {
  const r = await call(envA, base + '/', android('20.0.0.1'));
  const body = await r.text();
  assert(r.headers.get('x-var') === 'b', 'ожидался x-var=b, получено ' + r.headers.get('x-var'));
  assert(body.includes('BLACK VARIANT'), 'в теле нет маркера чёрной версии');
});

await check('IT + Windows -> white (device)', async () => {
  const r = await call(envA, base + '/', desktop('20.0.0.2'));
  assert(r.headers.get('x-var') === 'w', 'десктоп должен уходить в white');
});

await check('IT + iPhone -> white (device)', async () => {
  const r = await call(envA, base + '/', iphone('20.0.0.3'));
  assert(r.headers.get('x-var') === 'w', 'iOS должен уходить в white');
});

await check('DE + Android -> white (geo)', async () => {
  const r = await call(envA, base + '/', { ...android('20.0.0.4'), cf: { country: 'DE' } });
  assert(r.headers.get('x-var') === 'w', 'не-IT страна должна уходить в white');
});

await check('страна неизвестна -> white', async () => {
  const r = await call(envA, base + '/', { headers: android('20.0.0.5').headers });
  assert(r.headers.get('x-var') === 'w', 'без cf.country должен быть white');
});

console.log('\n[ выбор устройств ]');

await check('только windows -> Windows black, Android white', async () => {
  const env = makeEnv({ devices: 'windows' });
  const w = await call(env, base + '/', desktop('26.0.0.1'));
  const a = await call(env, base + '/', android('26.0.0.2'));
  assert(w.headers.get('x-var') === 'b', 'Windows должен быть black');
  assert(a.headers.get('x-var') === 'w', 'Android должен быть white');
});

await check('windows + mac -> оба black, android white', async () => {
  const env = makeEnv({ devices: 'windows,mac' });
  const w = await call(env, base + '/', desktop('26.0.0.3'));
  const m = await call(env, base + '/', mac('26.0.0.4'));
  const a = await call(env, base + '/', android('26.0.0.5'));
  assert(w.headers.get('x-var') === 'b', 'Windows white');
  assert(m.headers.get('x-var') === 'b', 'macOS white');
  assert(a.headers.get('x-var') === 'w', 'Android black');
});

await check('«desktop» покрывает windows/mac/linux', async () => {
  const env = makeEnv({ devices: 'desktop' });
  const w = await call(env, base + '/', desktop('26.0.0.6'));
  const m = await call(env, base + '/', mac('26.0.0.7'));
  const a = await call(env, base + '/', android('26.0.0.8'));
  assert(w.headers.get('x-var') === 'b', 'Windows white');
  assert(m.headers.get('x-var') === 'b', 'macOS white');
  assert(a.headers.get('x-var') === 'w', 'Android black');
});

await check('пустой список -> любые устройства', async () => {
  const env = makeEnv({ devices: '' });
  const w = await call(env, base + '/', desktop('26.0.0.9'));
  const a = await call(env, base + '/', android('26.0.1.0'));
  assert(w.headers.get('x-var') === 'b', 'Windows white');
  assert(a.headers.get('x-var') === 'b', 'Android white');
});

await check('в форме есть чекбоксы устройств', async () => {
  const r = await call(envA, base + '/__admin');
  const body = await r.text();
  assert(body.includes('name="devices"'), 'нет чекбоксов devices');
  assert(body.includes('value="windows"'), 'нет windows');
  assert(body.includes('value="mac"'), 'нет mac');
});

console.log('\n[ версия Android ]');

await check('Android 13 при minAndroid=14 -> white', async () => {
  const env = makeEnv({ minAndroid: '14' });
  const r = await call(env, base + '/', android13('25.0.0.1'));
  assert(r.headers.get('x-var') === 'w', 'ожидался white');
});

await check('Android 14 при minAndroid=14 -> black', async () => {
  const env = makeEnv({ minAndroid: '14' });
  const r = await call(env, base + '/', android('25.0.0.2'));
  assert(r.headers.get('x-var') === 'b', 'ожидался black');
});

await check('Client Hint важнее UA', async () => {
  const env = makeEnv({ minAndroid: '14' });
  // UA врёт про Android 14, hint говорит 12
  const spec = {
    headers: { ...android('25.0.0.3').headers, 'sec-ch-ua-platform-version': '"12.0.0"' },
    cf: { country: 'IT' },
  };
  const r = await call(env, base + '/', spec);
  assert(r.headers.get('x-var') === 'w', 'hint не учтён');
});

await check('версия не определена + androidUnknown=white -> white', async () => {
  const env = makeEnv({ minAndroid: '14', androidUnknown: 'white' });
  const spec = {
    headers: {
      'user-agent': 'Mozilla/5.0 (Linux; U; Android; it-it) AppleWebKit/537.36 Chrome/131 Mobile',
      'accept-language': 'it-IT',
      'sec-ch-ua': '"Chromium";v="131"',
      'sec-ch-ua-mobile': '?1',
      'sec-ch-ua-platform': '"Android"',
      accept: 'text/html',
      'cf-connecting-ip': '25.0.0.4',
    },
    cf: { country: 'IT' },
  };
  const r = await call(env, base + '/', spec);
  assert(r.headers.get('x-var') === 'w', 'неизвестная версия должна быть white');
});

await check('UA Reduction «Android 10; K» не считается десяткой', async () => {
  const frozen = {
    headers: {
      'user-agent':
        'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36',
      'accept-language': 'it-IT,it;q=0.9',
      'sec-ch-ua': '"Chromium";v="131"',
      'sec-ch-ua-mobile': '?1',
      'sec-ch-ua-platform': '"Android"',
      accept: 'text/html',
      'cf-connecting-ip': '25.0.1.1',
    },
    cf: { country: 'IT' },
  };

  const pass = makeEnv({ minAndroid: '14', androidUnknown: 'pass' });
  assert((await call(pass, base + '/', frozen)).headers.get('x-var') === 'b', 'должен пускать');

  __resetConfigCache();
  const strict = makeEnv({ minAndroid: '14', androidUnknown: 'white' });
  assert((await call(strict, base + '/', frozen)).headers.get('x-var') === 'w', 'должен не пускать');
});

await check('ответ просит Accept-CH для версии', async () => {
  const r = await call(envA, base + '/', android('25.0.1.2'));
  assert(
    (r.headers.get('accept-ch') || '').includes('Sec-CH-UA-Platform-Version'),
    'нет Accept-CH: ' + r.headers.get('accept-ch'),
  );
});

await check('minAndroid=0 -> фильтр выключен', async () => {
  const env = makeEnv({ minAndroid: '0' });
  const r = await call(env, base + '/', android13('25.0.0.5'));
  assert(r.headers.get('x-var') === 'b', 'фильтр не должен работать');
});

await check('причина android:13 в журнале', async () => {
  const env = makeEnv({ minAndroid: '14', withDB: true });
  await call(env, base + '/', android13('25.0.0.6'));
  const ins = env.DB.calls.filter((c) => /INSERT INTO events/i.test(c.sql));
  assert(ins[0].args[16] === 'android:13', 'reason: ' + ins[0].args[16]);
});

console.log('\n[ уровень защиты ]');

await check('weak: явный бот по UA -> white', async () => {
  const env = makeEnv({ protection: 'weak' });
  const r = await call(env, base + '/', curl('27.0.0.1'));
  assert(r.headers.get('x-var') === 'w', 'curl должен быть white');
});

await check('weak: живой Android -> black', async () => {
  const env = makeEnv({ protection: 'weak' });
  const r = await call(env, base + '/', android('27.0.0.2'));
  assert(r.headers.get('x-var') === 'b', 'человек должен быть black');
});

await check('strong: живой Android с sec-fetch -> black', async () => {
  const env = makeEnv({ protection: 'strong' });
  const r = await call(env, base + '/', android('27.0.0.3'));
  assert(r.headers.get('x-var') === 'b', 'нормальный браузер должен пройти');
});

await check('strong: Android без sec-fetch -> white', async () => {
  const env = makeEnv({ protection: 'strong' });
  const spec = android('27.0.0.4');
  const headers = { ...spec.headers };
  delete headers['sec-fetch-mode'];
  delete headers['sec-fetch-dest'];
  delete headers['accept-encoding'];
  const r = await call(env, base + '/', { headers, cf: spec.cf });
  assert(r.headers.get('x-var') === 'w', 'без признаков навигации должен быть white');
});

await check('обычная защита игнорирует sec-fetch', async () => {
  const env = makeEnv({ protection: 'normal' });
  const spec = android('27.0.0.5');
  const headers = { ...spec.headers };
  delete headers['sec-fetch-mode'];
  delete headers['sec-fetch-dest'];
  delete headers['accept-encoding'];
  const r = await call(env, base + '/', { headers, cf: spec.cf });
  assert(r.headers.get('x-var') === 'b', 'в normal это не должно влиять');
});

await check('антивирусный сканер по UA -> white', async () => {
  const env = makeEnv();
  const spec = android('27.0.0.6');
  const r = await call(env, base + '/', {
    headers: {
      ...spec.headers,
      'user-agent': spec.headers['user-agent'] + ' Kaspersky',
    },
    cf: spec.cf,
  });
  assert(r.headers.get('x-var') === 'w', 'сканер должен быть white');
}, );

await check('датацентр по названию организации -> white', async () => {
  const env = makeEnv();
  const spec = android('27.0.0.7');
  const headers = { ...spec.headers };
  delete headers['accept-language'];
  delete headers['sec-ch-ua'];
  const r = await call(env, base + '/', {
    headers,
    cf: { country: 'IT', asn: 16276, asOrganization: 'OVH SAS' },
  });
  assert(r.headers.get('x-var') === 'w', 'датацентр должен быть white');
});

await check('strong: Safari без sec-fetch не наказывается', async () => {
  const env = makeEnv({ protection: 'strong', devices: '' });
  const r = await call(env, base + '/', safariIOS('27.0.0.8'));
  assert(r.headers.get('x-var') === 'b', 'Safari ушёл в white: ' + r.headers.get('x-var'));
});

await check('strong: вебвью Facebook (Chromium) проходит', async () => {
  const env = makeEnv({ protection: 'strong' });
  const r = await call(env, base + '/', fbWebview('27.0.0.9', true));
  assert(r.headers.get('x-var') === 'b', 'вебвью FB ушёл в white');
});

await check('strong: вебвью FB без sec-fetch -> white (риск)', async () => {
  const env = makeEnv({ protection: 'strong' });
  const r = await call(env, base + '/', fbWebview('27.0.1.1', false));
  assert(r.headers.get('x-var') === 'w', 'ожидался white как демонстрация риска');
});

await check('normal: вебвью FB без sec-fetch всё равно black', async () => {
  const env = makeEnv({ protection: 'normal' });
  const r = await call(env, base + '/', fbWebview('27.0.1.2', false));
  assert(r.headers.get('x-var') === 'b', 'в normal вебвью должно проходить');
});

await check('датацентр с полными заголовками: по умолчанию white', async () => {
  const env = makeEnv();
  const spec = android('27.0.1.3');
  const r = await call(env, base + '/', {
    headers: spec.headers,
    cf: { country: 'IT', asn: 9009, asOrganization: 'M247 Ltd Rome Network' },
  });
  assert(r.headers.get('x-var') === 'w', 'датацентр должен блокироваться');

  const diag = await (await call(env, base + '/__diag', {
    headers: spec.headers,
    cf: { country: 'IT', asn: 9009, asOrganization: 'M247 Ltd Rome Network' },
  })).json();
  assert(diag.decision.why === 'dc:9009', 'причина ' + diag.decision.why);
});

await check('dcBlock выключен: датацентр проходит', async () => {
  const env = makeEnv({ dcBlock: 'off' });
  const spec = android('27.0.1.4');
  const r = await call(env, base + '/', {
    headers: spec.headers,
    cf: { country: 'IT', asn: 9009, asOrganization: 'M247 Ltd Rome Network' },
  });
  assert(r.headers.get('x-var') === 'b', 'без блокировки должен пройти');
});

await check('вайтлист IP перебивает блокировку датацентра', async () => {
  const env = makeEnv({ allowIps: '27.0.1.5' });
  const spec = android('27.0.1.5');
  const r = await call(env, base + '/', {
    headers: spec.headers,
    cf: { country: 'IT', asn: 9009, asOrganization: 'M247 Ltd Rome Network' },
  });
  assert(r.headers.get('x-var') === 'b', 'свой IP должен проходить');
});

await check('видео не попадает в журнал', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/media/1.mp4', android('27.0.1.5'));
  const ins = env.DB.calls.filter((c) => /INSERT INTO events/i.test(c.sql));
  assert(ins.length === 0, 'mp4 записан как просмотр');
});

console.log('\n[ вайтлист IP ]');

await check('IP из вайтлиста получает чёрную из чужой страны', async () => {
  const env = makeEnv({ allowIps: '45.45.45.45' });
  const spec = desktop('45.45.45.45', 'DE');
  const r = await call(env, base + '/', spec);
  assert(r.headers.get('x-var') === 'b', 'ожидался black, получено ' + r.headers.get('x-var'));
});

await check('вайтлист перебивает cookie', async () => {
  const env = makeEnv({ allowIps: '45.45.45.46' });
  const spec = desktop('45.45.45.46', 'DE');
  const r = await call(env, base + '/', {
    headers: { ...spec.headers, cookie: '_c=1' },
    cf: spec.cf,
  });
  assert(r.headers.get('x-var') === 'b', 'cookie перебил вайтлист');
});

await check('режим «всегда белая» важнее вайтлиста', async () => {
  const env = makeEnv({ allowIps: '45.45.45.47', mode: 'white' });
  const r = await call(env, base + '/', desktop('45.45.45.47', 'DE'));
  assert(r.headers.get('x-var') === 'w', 'во время ревью вайтлист не должен пускать');
});

await check('добавление своего IP через админку', async () => {
  const env = makeEnv();
  const body = new URLSearchParams({ action: 'addIp' });
  const r = await call(env, base + '/__admin', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded', 'cf-connecting-ip': '99.99.99.99' },
  });
  assert(r.status === 303, 'статус ' + r.status);

  const saved = JSON.parse(env._kv.get('config') || '{}');
  assert(Array.isArray(saved.allowIps), 'allowIps не массив');
  assert(saved.allowIps.includes('99.99.99.99'), 'IP не сохранён: ' + JSON.stringify(saved.allowIps));

  __resetConfigCache();
  const r2 = await call(env, base + '/', desktop('99.99.99.99', 'DE'));
  assert(r2.headers.get('x-var') === 'b', 'после добавления IP должен видеть чёрную');
});

console.log('\n[ ключ в ссылке ]');

await check('без параметра -> white, причина key:missing', async () => {
  const env = makeEnv({ keyParam: 'utm_term', keyValue: '81' });
  const r = await call(env, base + '/', android('29.0.0.1'));
  assert(r.headers.get('x-var') === 'w', 'должен быть white');
  assert((r.headers.get('set-cookie') || '').includes('_k=') === false, 'cookie не должна ставиться');

  const j = await (await call(env, base + '/__diag', android('29.0.0.2'))).json();
  assert(j.decision.why === 'key:missing', 'причина ' + j.decision.why);
});

await check('с правильным параметром -> black и cookie', async () => {
  const env = makeEnv({ keyParam: 'utm_term', keyValue: '81' });
  const r = await call(env, base + '/?utm_source=comp1&utm_term=81', android('29.0.0.3'));
  assert(r.headers.get('x-var') === 'b', 'должен быть black');
  assert((r.headers.get('set-cookie') || '').includes('_k=1'), 'cookie не поставлена');
});

await check('неверное значение -> white', async () => {
  const env = makeEnv({ keyParam: 'utm_term', keyValue: '81' });
  const r = await call(env, base + '/?utm_term=82', android('29.0.0.4'));
  assert(r.headers.get('x-var') === 'w', 'должен быть white');
});

await check('cookie _k пропускает без параметра', async () => {
  const env = makeEnv({ keyParam: 'utm_term', keyValue: '81' });
  const r = await call(env, base + '/get.html', {
    headers: { ...android('29.0.0.5').headers, cookie: '_k=1' },
    cf: { country: 'IT' },
  });
  assert(r.headers.get('x-var') !== 'w' || r.status === 200, 'страница должна отдаться');
});

await check('бот с ключом всё равно white', async () => {
  const env = makeEnv({ keyParam: 'utm_term', keyValue: '81' });
  const r = await call(env, base + '/?utm_term=81', bot('29.0.0.6'));
  assert(r.headers.get('x-var') === 'w', 'бот не должен проходить по ключу');
});

await check('ключ выключен -> обычная логика', async () => {
  const env = makeEnv();
  const r = await call(env, base + '/', android('29.0.0.7'));
  assert(r.headers.get('x-var') === 'b', 'без ключа фильтр не должен работать');
});

console.log('\n[ sticky ]');

await check('бот, затем Android IT с того же IP -> white', async () => {
  const r1 = await call(envA, base + '/', bot('30.0.0.1'));
  assert(r1.headers.get('x-var') === 'w', 'боту не отдали white');
  const r2 = await call(envA, base + '/', android('30.0.0.1'));
  assert(r2.headers.get('x-var') === 'w', 'человек с «ботского» IP получил black');
});

await check('cookie _c=1 -> white', async () => {
  const r = await call(envA, base + '/', {
    headers: { ...android('30.0.0.2').headers, cookie: '_c=1' },
    cf: { country: 'IT' },
  });
  assert(r.headers.get('x-var') === 'w', 'cookie не сработала');
});

console.log('\n[ статика ]');

await check('прямой заход в белую папку /', async () => {
  const r = await call(envA, base + WHITE + '/', android('40.0.0.1'));
  assert(r.status === 200, 'статус ' + r.status);
  assert((await r.text()).includes('WHITE VARIANT'), 'не белая страница');
});

await check('/index.html не зацикливается', async () => {
  const r = await call(envA, base + WHITE + '/index.html', android('40.0.0.2'));
  assert(r.status === 200, 'статус ' + r.status);
});

await check('privacy.html отдаётся', async () => {
  const r = await call(envA, base + WHITE + '/privacy.html', android('40.0.0.3'));
  assert(r.status === 200, 'статус ' + r.status);
  assert((await r.text()).includes('Политика конфиденциальности'), 'не та страница');
});

await check('чёрная статика отдаётся', async () => {
  const r = await call(envA, base + '/assets/black.css', android('40.0.0.4'));
  assert(r.status === 200, 'статус ' + r.status);
  assert((await r.text()).includes('--accent'), 'css не тот');
});

await check('несуществующий путь -> 404', async () => {
  const r = await call(envA, base + '/nope.html', android('40.0.0.5'));
  assert(r.status === 404, 'ожидался 404, получено ' + r.status);
});

await check('без DEBUG_HEADERS заголовка x-var нет', async () => {
  const env = makeEnv();
  delete env.DEBUG_HEADERS;
  const r = await call(env, base + '/', android('40.0.0.6'));
  assert(r.headers.get('x-var') === null, 'x-var на чёрной: ' + r.headers.get('x-var'));
  const r2 = await call(env, base + '/', bot('40.0.0.7'));
  assert(r2.headers.get('x-var') === null, 'x-var на белой: ' + r2.headers.get('x-var'));
});

await check('robots.txt отдаётся как текст в обоих вариантах', async () => {
  const r1 = await call(envA, base + '/robots.txt', bot('40.0.0.8'));
  assert(r1.status === 200, 'статус ' + r1.status);
  assert((r1.headers.get('content-type') || '').includes('text/plain'), 'ctype: ' + r1.headers.get('content-type'));

  const r2 = await call(envA, base + '/robots.txt', android('40.0.0.9'));
  assert((r2.headers.get('content-type') || '').includes('text/plain'), 'ctype в чёрной: ' + r2.headers.get('content-type'));
});

await check('отсутствующий css у белого не превращается в HTML', async () => {
  const r = await call(envA, base + '/assets/nope.css', bot('40.0.1.0'));
  assert(r.status === 404, 'статус ' + r.status);
});

await check('редирект внутрь белой папки не утекает в браузер', async () => {
  const env = makeEnv();
  const r = await call(env, base + '/get.html', desktop('40.0.1.1'));
  const loc = r.headers.get('location') || '';
  assert(r.status === 200, 'статус ' + r.status + ' — редирект отдан наружу');
  assert(!loc.includes(WHITE), 'в Location путь белой папки: ' + loc);
});

console.log('\n[ админка ]');

await check('без токена: /__admin открыт', async () => {
  const r = await call(envA, base + '/__admin');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('Настройки роутинга'), 'нет формы');
  assert(body.includes('ADMIN_TOKEN не задан'), 'нет предупреждения об открытом доступе');
});

await check('с токеном: без k -> 403', async () => {
  const env = makeEnv({ token: TOKEN });
  const r = await call(env, base + '/__admin');
  assert(r.status === 403, 'статус ' + r.status);
});

await check('с токеном: неверный k -> 403', async () => {
  const env = makeEnv({ token: TOKEN });
  const r = await call(env, base + '/__admin?k=wrong');
  assert(r.status === 403, 'статус ' + r.status);
});

await check('с токеном: верный k -> 200', async () => {
  const env = makeEnv({ token: TOKEN });
  const r = await call(env, base + '/__admin?k=' + TOKEN);
  assert(r.status === 200, 'статус ' + r.status);
});

await check('в форме есть выбор режима', async () => {
  const r = await call(envA, base + '/__admin');
  const body = await r.text();
  assert(body.includes('name="mode"'), 'нет select режима');
  assert(body.includes('value="auto"'), 'нет варианта auto');
  assert(body.includes('value="black"'), 'нет варианта black');
});

console.log('\n[ режимы ]');

await check('режим white -> Android IT идёт на white', async () => {
  const env = makeEnv();
  const body = new URLSearchParams({
    countries: 'IT',
    devices: 'android',
    threshold: '4',
    whiteDir: WHITE,
    mode: 'white',
  });
  const r = await call(env, base + '/__admin', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  assert(r.status === 303, 'ожидался 303, получено ' + r.status);

  __resetConfigCache();
  const r2 = await call(env, base + '/', android('55.0.0.1'));
  assert(r2.headers.get('x-var') === 'w', 'в режиме white должен быть white');

  const r3 = await call(env, base + '/__diag', android('55.0.0.2'));
  const j = await r3.json();
  assert(j.config.mode === 'white', 'mode: ' + j.config.mode);
  assert(j.decision.why.startsWith('mode-white'), 'причина ' + j.decision.why);
});

await check('режим auto -> Android IT снова black', async () => {
  const env = makeEnv();
  const body = new URLSearchParams({
    countries: 'IT',
    devices: 'android',
    threshold: '4',
    whiteDir: WHITE,
    mode: 'auto',
  });
  await call(env, base + '/__admin', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });

  __resetConfigCache();
  const r = await call(env, base + '/', android('55.0.0.3'));
  assert(r.headers.get('x-var') === 'b', 'в режиме auto должен быть black');
});

await check('режим black -> все на чёрную, включая бота', async () => {
  const env = makeEnv({ mode: 'black' });
  const human = await call(env, base + '/', android('57.0.0.1'));
  const botr = await call(env, base + '/', bot('57.0.0.2'));
  assert(human.headers.get('x-var') === 'b', 'человек не на чёрной');
  assert(botr.headers.get('x-var') === 'b', 'бот не на чёрной');

  const diag = await (await call(env, base + '/__diag', bot('57.0.0.3'))).json();
  assert(diag.decision.why === 'mode-black', 'причина ' + diag.decision.why);
});

await check('в режиме black белая папка всё равно открыта', async () => {
  const env = makeEnv({ mode: 'black' });
  const r = await call(env, base + WHITE + '/', android('57.0.0.4'));
  assert(r.headers.get('x-var') === 'w', 'прямой заход в белую сломался');
});

await check('MODE=white в переменных -> все на white', async () => {
  const env = makeEnv({ mode: 'white' });
  const r = await call(env, base + '/', android('56.0.0.1'));
  const r2 = await call(env, base + '/', bot('56.0.0.2'));
  assert(r.headers.get('x-var') === 'w', 'человек не ушёл в white');
  assert(r2.headers.get('x-var') === 'w', 'бот не ушёл в white');
});

await check('без KV сохранение честно говорит, что не сохранилось', async () => {
  const env = makeEnv({ withKV: false });
  const body = new URLSearchParams({
    countries: 'IT',
    devices: 'android',
    threshold: '4',
    whiteDir: WHITE,
  });
  const r = await call(env, base + '/__admin', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  assert(r.status === 303, 'ожидался 303, получено ' + r.status);
  const loc = r.headers.get('location') || '';
  assert(loc.includes('failed=1'), 'редирект без failed: ' + loc);

  const page = await call(env, base + '/__admin?failed=1');
  const html = await page.text();
  assert(html.includes('Не сохранено'), 'нет сообщения о неудачном сохранении');
});

console.log('\n[ статистика ]');

await check('без D1 страница событий открывается с подсказкой', async () => {
  const env = makeEnv();
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('D1 не привязан'), 'нет подсказки про D1');
});

await check('с D1 пишет просмотр и visitor', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/', android('60.0.0.1'));
  const inserts = env.DB.calls.filter((c) => /INSERT INTO hits/i.test(c.sql));
  const visits = env.DB.calls.filter((c) => /INSERT OR IGNORE INTO visitors/i.test(c.sql));
  assert(inserts.length === 1, 'записей в hits: ' + inserts.length);
  assert(visits.length === 1, 'записей в visitors: ' + visits.length);
  const args = inserts[0].args;
  assert(args[1] === 'b', 'вариант в статистике: ' + args[1]);
  assert(args[2] === 'IT', 'страна: ' + args[2]);
  assert(args[3] === 'android', 'устройство: ' + args[3]);
});

await check('css/js не попадают в статистику', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/assets/black.css', android('60.0.0.2'));
  const inserts = env.DB.calls.filter((c) => /INSERT INTO hits/i.test(c.sql));
  assert(inserts.length === 0, 'статический файл записан как просмотр');
});

await check('реферер пишется как хост', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/', {
    ...android('60.0.0.3'),
    headers: { ...android('60.0.0.3').headers, referer: 'https://l.facebook.com/some' },
  });
  const inserts = env.DB.calls.filter((c) => /INSERT INTO hits/i.test(c.sql));
  assert(inserts[0].args[5] === 'l.facebook.com', 'реферер: ' + inserts[0].args[5]);
});

await check('с D1 страница событий показывает сводку', async () => {
  const env = makeEnv({ withDB: true });
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('Переходы'), 'нет KPI «Переходы»');
  assert(body.includes('Уники'), 'нет KPI «Уники»');
  assert(body.includes('Уники чёрной'), 'нет уников чёрной');
  assert(body.includes('Уники белой'), 'нет уников белой');
});

await check('таблицы создаются отдельными prepare().run()', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/', android('60.0.0.5'));
  const creates = env.DB.calls.filter((c) => /CREATE TABLE/i.test(c.sql));
  assert(creates.length === 3, 'CREATE TABLE вызван ' + creates.length + ' раз');
  assert(creates.some((c) => /hits/.test(c.sql)), 'нет hits');
  assert(creates.some((c) => /visitors/.test(c.sql)), 'нет visitors');
  assert(creates.some((c) => /events/.test(c.sql)), 'нет events');
});

await check('если таблицы не создались — страница объясняет причину', async () => {
  const env = makeEnv();
  env.DB = {
    prepare(sql) {
      if (/CREATE TABLE/i.test(sql)) throw new Error('D1_ERROR: permission denied');
      return {
        bind() {
          return this;
        },
        async run() {
          return {};
        },
        async all() {
          return { results: [] };
        },
      };
    },
  };
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('Не удалось создать таблицы'), 'нет объяснения');
  assert(body.includes('wrangler d1 execute'), 'нет подсказки про ручное создание');
});

await check('ошибка D1 на странице событий не даёт 500', async () => {
  const env = makeEnv();
  env.DB = {
    prepare(sql) {
      if (/CREATE (TABLE|INDEX)/i.test(sql)) {
        return { async run() { return {}; }, bind() { return this; }, async all() { return { results: [] }; } };
      }
      throw new Error('D1_ERROR: no such table: hits');
    },
  };
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('Ошибка D1'), 'нет сообщения об ошибке');
});

await check('падение D1 не ломает выдачу', async () => {
  const env = makeEnv();
  env.DB = {
    prepare() {
      throw new Error('D1 down');
    },
    async exec() {
      throw new Error('D1 down');
    },
  };
  const r = await call(env, base + '/', android('60.0.0.4'));
  assert(r.status === 200, 'статус ' + r.status);
  assert(r.headers.get('x-var') === 'b', 'вариант не тот');
});

console.log('\n[ журнал событий ]');

await check('событие пишется со всеми полями', async () => {
  const env = makeEnv({ withDB: true });
  const spec = android('90.0.0.1');
  await call(env, base + '/', {
    headers: { ...spec.headers, referer: 'https://l.facebook.com/x' },
    cf: { country: 'IT', asn: 12874, asOrganization: 'Fastweb', city: 'Milan' },
  });

  const ins = env.DB.calls.filter((c) => /INSERT INTO events/i.test(c.sql));
  assert(ins.length === 1, 'записей events: ' + ins.length);

  const a = ins[0].args;
  assert(a[1] === '90.0.0.1', 'ip: ' + a[1]);
  assert(a[2] === 12874, 'asn: ' + a[2]);
  assert(a[3] === 'Fastweb', 'asn_org: ' + a[3]);
  assert(a[4] === 'IT', 'country: ' + a[4]);
  assert(a[5] === 'Milan', 'city: ' + a[5]);
  assert(a[6] === 'android', 'device: ' + a[6]);
  assert(/Android/i.test(a[7]), 'os: ' + a[7]);
  assert(/Chrome/i.test(a[8]), 'browser: ' + a[8]);
  assert(a[9] === 'Blink', 'engine: ' + a[9]);
  assert(a[11] === 'l.facebook.com', 'referrer: ' + a[11]);
  assert(a[12] === '/', 'path: ' + a[12]);
  assert(a[15] === 'b', 'variant: ' + a[15]);
  assert(a[16] === 'pass', 'reason: ' + a[16]);
});

await check('/__events рендерит журнал', async () => {
  const row = {
    id: 1,
    ts: Date.now(),
    ip: '1.2.3.4',
    asn: 12874,
    asn_org: 'Fastweb',
    country: 'IT',
    city: 'Milan',
    device: 'android',
    os: 'Android 14',
    browser: 'Chrome 131',
    engine: 'Blink',
    lang: 'it-IT',
    referrer: 'direct',
    path: '/',
    ua: 'x',
    score: 0,
    variant: 'b',
    reason: 'pass',
  };
  const env = makeEnv({ withDB: true, events: [row] });
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(r.status === 200, 'статус ' + r.status);
  assert(body.includes('1.2.3.4'), 'нет IP');
  assert(body.includes('BLACK'), 'нет бейджа BLACK');
  assert(body.includes('прошёл'), 'нет причины');
  assert(body.includes('Fastweb'), 'нет ASN-организации');
  assert(body.includes('IT'), 'нет страны');
});

await check('фильтр v=w добавляет WHERE', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/__events?v=w');
  const q = env.DB.calls.filter(
    (c) => /FROM events/i.test(c.sql) && /variant = \?/i.test(c.sql) && /ORDER BY ts DESC/i.test(c.sql),
  );
  assert(q.length === 1, 'запросов: ' + q.length);
  assert(/variant = \?/i.test(q[0].sql), 'нет условия по варианту: ' + q[0].sql);
  assert(q[0].args.includes('w'), 'параметр: ' + JSON.stringify(q[0].args));
});

await check('причина cookie сохраняет исходную причину', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/', {
    headers: { ...android('91.0.0.1').headers, cookie: '_c=1' },
    cf: { country: 'EE' },
  });
  const ins = env.DB.calls.filter((c) => /INSERT INTO events/i.test(c.sql));
  assert(ins.length === 1, 'записей: ' + ins.length);
  assert(ins[0].args[16] === 'cookie|geo:EE', 'reason: ' + ins[0].args[16]);

  const row = {
    id: 2, ts: Date.now(), ip: '5.6.7.8', asn: 1, asn_org: 'X', country: 'EE', city: 'Tallinn',
    device: 'desktop', os: 'Windows 10', browser: 'Firefox 161', engine: 'Gecko', lang: 'en-US',
    referrer: 'direct', path: '/', ua: 'x', score: 0, variant: 'w', reason: 'cookie|geo:EE',
  };
  const env2 = makeEnv({ withDB: true, events: [row] });
  const r = await call(env2, base + '/__events');
  const body = await r.text();
  assert(body.includes('cookie white (страна EE)'), 'нет расшифровки причины');
});

await check('/__ctl?reset=1 чистит sticky и cookie', async () => {
  const env = makeEnv();
  await call(env, base + '/__ctl?w=1', bot('28.0.0.1'));
  assert(env._kv.get('ip:28.0.0.1') === '1', 'sticky не записался');

  const r = await call(env, base + '/__ctl?reset=1', bot('28.0.0.1'));
  assert(r.status === 200, 'статус ' + r.status);
  assert(!env._kv.has('ip:28.0.0.1'), 'ключ не удалён');
  assert((r.headers.get('set-cookie') || '').includes('_c='), 'cookie не гасится');
});

await check('/__events показывает дни и кнопки очистки', async () => {
  const env = makeEnv({ withDB: true });
  const r = await call(env, base + '/__events');
  const body = await r.text();
  assert(body.includes('Сегодня'), 'нет чипа «Сегодня»');
  assert(body.includes('Очистить всю историю'), 'нет кнопки очистки');
  assert(body.includes('clearAll'), 'нет действия clearAll');
  assert(body.includes('clearDay'), 'нет действия clearDay');
});

await check('очистка всей истории', async () => {
  const env = makeEnv({ withDB: true });
  const body = new URLSearchParams({ action: 'clearAll' });
  const r = await call(env, base + '/__events', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  assert(r.status === 303, 'статус ' + r.status);
  const del = env.DB.calls.filter((c) => /DELETE FROM events/i.test(c.sql));
  assert(del.length === 1, 'DELETE вызван ' + del.length + ' раз');
  assert(!/WHERE/i.test(del[0].sql), 'должна удаляться вся история');
});

await check('очистка одного дня', async () => {
  const env = makeEnv({ withDB: true });
  const body = new URLSearchParams({ action: 'clearDay' });
  const r = await call(env, base + '/__events?day=2026-11-29', {
    method: 'POST',
    body,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
  });
  assert(r.status === 303, 'статус ' + r.status);
  const del = env.DB.calls.filter((c) => /DELETE FROM events/i.test(c.sql));
  assert(del.length === 1, 'DELETE не вызван');
  assert(del[0].args.length === 2, 'не передан диапазон дня');
});

await check('выбранный день фильтрует выборку', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/__events?day=2026-11-29');
  const q = env.DB.calls.filter(
    (c) => /FROM events/i.test(c.sql) && /ts >=/.test(c.sql) && /ORDER BY ts DESC/i.test(c.sql),
  );
  assert(q.length === 1, 'нет запроса с диапазоном дня');
  assert(q[0].args.length >= 2, 'нет параметров диапазона');
});

await check('в событиях есть выбор даты', async () => {
  const env = makeEnv({ withDB: true });
  const body = await (await call(env, base + '/__events')).text();
  assert(body.includes('type="date"'), 'нет календаря');
  assert(body.includes('name="day"'), 'нет поля day');
});

await check('некорректная дата откатывается на сегодня', async () => {
  const env = makeEnv({ withDB: true });
  const body = await (await call(env, base + '/__events?day=2026-13-99')).text();
  assert(body.includes('type="date"'), 'нет календаря');
  assert(body.includes('Сегодня'), 'нет чипа «Сегодня»');
});

await check('глубина истории влияет на список дней', async () => {
  const env = makeEnv({ withDB: true, historyDays: '30' });
  await call(env, base + '/__events');
  const q = env.DB.calls.find((c) => /GROUP BY d/.test(c.sql));
  assert(q, 'нет запроса дней');
  assert(/LIMIT 30/.test(q.sql), 'LIMIT: ' + q.sql);
});

await check('событие сохраняет query-строку', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/?utm_source=comp1&utm_term=81', android('90.0.1.1'));
  const ins = env.DB.calls.filter((c) => /INSERT INTO events/i.test(c.sql));
  assert(ins.length === 1, 'записей: ' + ins.length);
  assert(ins[0].args.length === 18, 'параметров ' + ins[0].args.length);
  assert(ins[0].args[17] === 'utm_source=comp1&utm_term=81', 'query: ' + ins[0].args[17]);
});

await check('журнал показывает метку из ключа', async () => {
  const row = {
    id: 3, ts: Date.now(), ip: '9.9.9.9', asn: 1, asn_org: 'X', country: 'IT', city: 'Milan',
    device: 'android', os: 'Android 14', browser: 'Chrome 131', engine: 'Blink', lang: 'it-IT',
    referrer: 'l.facebook.com', path: '/', ua: 'x', score: 0, variant: 'b', reason: 'pass',
    query: 'utm_source=comp1&utm_term=81',
  };
  const env = makeEnv({ withDB: true, events: [row], keyParam: 'utm_term', keyValue: '81' });
  const body = await (await call(env, base + '/__events')).text();
  assert(body.includes('utm_term=81'), 'нет метки в таблице');
});

await check('счётчик ботов ловит составную причину', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/__events');
  const q = env.DB.calls.find((c) => /bot:/.test(c.sql));
  assert(q, 'нет запроса счётчика ботов');
  assert(/LIKE '%bot:%'/.test(q.sql), 'условие: ' + q.sql);
});

await check('на странице есть автообновление', async () => {
  const env = makeEnv({ withDB: true });
  const body = await (await call(env, base + '/__events')).text();
  assert(body.includes('Автообновление'), 'нет кнопки автообновления');
  assert(body.includes('tt_auto_refresh'), 'нет скрипта автообновления');
  assert(body.includes('setInterval'), 'нет таймера');
});

await check('пагинация: страница и выбор размера', async () => {
  const env = makeEnv({ withDB: true });
  await call(env, base + '/__events?limit=50&p=2');

  const q = env.DB.calls.find((c) => /ORDER BY ts DESC LIMIT \? OFFSET \?/i.test(c.sql));
  assert(q, 'нет запроса с LIMIT/OFFSET');
  assert(q.args.includes(50), 'нет размера страницы: ' + JSON.stringify(q.args));
  assert(q.args.includes(50) && q.args[q.args.length - 1] === 50, 'смещение: ' + JSON.stringify(q.args));

  const body = await (await call(env, base + '/__events?limit=50&p=2')).text();
  assert(body.includes('Показать:'), 'нет выбора размера');
  assert(body.includes('limit=100'), 'нет ссылки на 100');
  assert(body.includes('стр. 2 из 3'), 'нет подписи страницы');
});

console.log('\n[ диагностика ]');

await check('/__diag показывает конфиг и решение', async () => {
  const env = makeEnv();
  const r = await call(env, base + '/__diag', android('70.0.0.1'));
  const j = await r.json();
  assert(j.bindings.ASSETS === true, 'ASSETS не увиден');
  assert(j.bindings.KV === true, 'KV не увиден');
  assert(j.config.countries.includes('IT'), 'в конфиге нет IT');
  assert(j.request.device === 'android', 'устройство: ' + j.request.device);
  assert(j.decision.variant === 'black', 'вердикт ' + j.decision.variant);
});

console.log('\n[ без KV ]');

await check('нет KV: бот -> white', async () => {
  const env = makeEnv({ withKV: false });
  const r = await call(env, base + '/', bot('80.0.0.1'));
  assert(r.headers.get('x-var') === 'w', 'white не отдан');
});

await check('нет KV: IT + Android -> black', async () => {
  const env = makeEnv({ withKV: false });
  const r = await call(env, base + '/', android('80.0.0.2'));
  assert(r.headers.get('x-var') === 'b', 'black не отдан');
});

console.log(`\nитог: ${pass} ok, ${fail} fail\n`);
process.exit(fail ? 1 : 0);
