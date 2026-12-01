/**
 * Edge router: один домен, два варианта контента.
 *
 *   dist/                      -> чёрный сайт (корень домена)
 *   dist/<whiteDir>/           -> белый сайт
 *
 * Чёрная версия отдаётся только если клоака включена и запрос прошёл все фильтры:
 * не бот -> страна из списка -> устройство из списка.
 *
 * Управление: /__admin (настройки, тумблер), /__stats (статистика), /__diag.
 * Если ADMIN_TOKEN пустой — эти ручки открыты без токена.
 */

const STRICT =
  /facebookexternalhit|meta-externalagent|googlebot|adsbot-google|mediapartners-google|bingbot|yandex(bot|images|metrika)|applebot|duckduckbot|ahrefs|semrush|mj12|petalbot|bytespider|screaming ?frog|dataforseo|serpstat|sitechecker|urlscan|lighthouse|pagespeed/i;

const GENERIC =
  /bot|crawl|spider|preview|headless|phantom|puppeteer|playwright|selenium|python-requests|curl\/|wget|go-http-client|okhttp|httpclient|axios|java\/|libwww|scrapy/i;

// Антивирусные и репутационные сканеры: ходят по ссылкам из писем и проверяют лендинги.
const SCANNER =
  /avast|avg ?secure|dr\.?web|kaspersky|norton|mcafee|eset|bitdefender|sophos|trend ?micro|comodo|webroot|fortinet|palo ?alto|zscaler|barracuda|proofpoint|mimecast|virustotal|sucuri|shodan|censys|binaryedge|netcraft|phishtank|safebrowsing|google-?safety/i;

// Хостинги, VPS и датацентры — оттуда идут краулеры, сканеры и прокси.
const DC_ASN = new Set([
  16509, 14618, 15169, 396982, 8075, 16276, 24940, 14061, 63949, 20473, 9009,
  51167, 12876, 197540, 60781, 16265, 28753, 8560, 26496, 32244, 36352, 46606,
  53667, 62240, 199524, 200000, 30781, 16247, 60404, 15626, 41378, 49981,
  44013, 394711, 210644, 208091, 60117, 59711, 44477, 205544,
]);

// То же самое, но по названию организации из request.cf.
const DC_ORG =
  /(hosting|data ?cent(er|re)|colocation|dedicated server|virtual server|\bvps\b|\bovh\b|hetzner|digitalocean|digital ocean|linode|vultr|contabo|scaleway|leaseweb|choopa|m247|kamatera|hostwinds|hostinger|serverius|psychz|quadranet|frantech|buyvm|gcore|bunny ?cdn|cdn77|alibaba|tencent|amazon data|oracle cloud|microsoft azure)/i;

const DEFAULT_WHITE_DIR = '/_w9kf4jd8s2kf9s0d3j2k1';
const CONFIG_KEY = 'config';
const CONFIG_TTL = 15000;
const STICKY_TTL = 86400;

const SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS hits (
  day TEXT NOT NULL,
  variant TEXT NOT NULL,
  country TEXT NOT NULL,
  device TEXT NOT NULL,
  reason TEXT NOT NULL,
  referrer TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, variant, country, device, reason, referrer)
)`,
  `CREATE TABLE IF NOT EXISTS visitors (
  day TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  variant TEXT NOT NULL,
  PRIMARY KEY (day, ip_hash)
)`,
  `CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  ip TEXT NOT NULL,
  asn INTEGER,
  asn_org TEXT,
  country TEXT,
  city TEXT,
  device TEXT,
  os TEXT,
  browser TEXT,
  engine TEXT,
  lang TEXT,
  referrer TEXT,
  path TEXT,
  ua TEXT,
  score INTEGER,
  variant TEXT,
  reason TEXT,
  query TEXT
)`,
  `CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts DESC)`,
];

// Колонки, добавленные после первого релиза. Ошибка «уже есть» игнорируется.
const MIGRATIONS = [`ALTER TABLE events ADD COLUMN query TEXT`];

/* ---------- классификация ---------- */

/**
 * Вердикт «бот». Уровень защиты меняет набор сигналов:
 *   weak   — только User-Agent (минимум ложных срабатываний)
 *   normal — UA + ASN датацентра + заголовки браузера
 *   strong — плюс обязательные признаки навигации браузера
 */
function botScore(req, protection = 'normal') {
  const cf = req.cf || {};
  const h = req.headers;
  const ua = h.get('user-agent') || '';
  let s = 0;

  if (STRICT.test(ua)) s += 6;
  else if (GENERIC.test(ua)) s += protection === 'weak' ? 4 : 3;

  if (SCANNER.test(ua)) s += 6;
  if (cf.botManagement && cf.botManagement.verifiedBot) s += 6;

  // Слабая защита дальше не смотрит: только явные боты.
  if (protection === 'weak') return s;

  const bm = cf.botManagement && cf.botManagement.score;
  if (typeof bm === 'number' && bm < 30) s += 4;

  // Датацентр: ASN и название организации описывают одно и то же, поэтому
  // считаем один раз. В сильной защите вес выше — она режет VPN и хостинги.
  const dcHit = DC_ASN.has(cf.asn) || (cf.asOrganization && DC_ORG.test(cf.asOrganization));
  if (dcHit) s += protection === 'strong' ? 4 : 2;

  if (!h.get('accept-language')) s += 1;
  if (!h.get('sec-ch-ua')) s += 1;
  if (cf.httpProtocol === 'HTTP/1.0') s += 2;

  if (protection === 'strong') {
    // Признаки навигации спрашиваем только у Chromium-подобных браузеров:
    // Safari до 16.4 и Firefox до 90 их не шлют, и это не признак бота.
    const chromium =
      /Chrome\/|Chromium\/|CriOS\/|Edg\/|EdgA\/|OPR\/|SamsungBrowser\//i.test(ua) ||
      !!h.get('sec-ch-ua');

    if (chromium) {
      if (!h.get('sec-fetch-mode')) s += 3;
      if (!h.get('sec-fetch-dest')) s += 2;
    }

    if (!/gzip|br|zstd/i.test(h.get('accept-encoding') || '')) s += 2;
    const tls = String(cf.tlsVersion || '');
    if (/^TLSv1(\.1)?$/.test(tls)) s += 3;
  }

  return s;
}

/**
 * android | ios | windows | mac | linux | mobile | unknown
 * Порядок проверок важен: в UA Android тоже есть Linux, а у iPhone — «like Mac OS X».
 */
function detectDevice(req) {
  const h = req.headers;
  const ua = h.get('user-agent') || '';
  const platform = (h.get('sec-ch-ua-platform') || '').replace(/"/g, '').toLowerCase();
  const mobile = h.get('sec-ch-ua-mobile') === '?1';

  if (platform === 'android' || /android/i.test(ua)) return 'android';
  if (platform === 'ios' || /iphone|ipad|ipod/i.test(ua)) return 'ios';
  if (platform === 'windows' || /windows nt/i.test(ua)) return 'windows';
  if (platform === 'macos' || platform === 'macosx' || /macintosh|mac os x/i.test(ua)) return 'mac';
  if (platform === 'linux' || /x11|linux/i.test(ua)) return 'linux';
  if (mobile) return 'mobile';
  return 'unknown';
}

const DESKTOP_GROUP = new Set(['windows', 'mac', 'linux']);

/** Признак датацентра: ASN из списка или название организации. */
function isDatacenter(req) {
  const cf = req.cf || {};
  if (DC_ASN.has(cf.asn)) return true;
  return Boolean(cf.asOrganization && DC_ORG.test(cf.asOrganization));
}

/** Пустой список = пускаем все устройства. «desktop» = windows + mac + linux. */
function deviceAllowed(list, device) {
  if (!list.length) return true;
  if (list.includes(device)) return true;
  if (list.includes('desktop') && DESKTOP_GROUP.has(device)) return true;
  return false;
}

/** Разбор UA для журнала событий: ОС, браузер, движок. */
function parseUA(ua) {
  const s = String(ua || '');
  let os = '—';
  let m;

  if ((m = s.match(/Android\s+([\d.]+)/i))) {
    // Chrome 110+ отдаёт всем версиям 10+ одинаковое «Android 10; K»
    os = /Android\s+10;\s*K\)/i.test(s) ? 'Android 10+' : 'Android ' + m[1].split('.')[0];
  }
  else if (/iPhone|iPad|iPod/i.test(s)) os = 'iOS';
  else if ((m = s.match(/Windows NT 10/i))) os = 'Windows 10';
  else if (/Windows NT 6\.3/i.test(s)) os = 'Windows 8.1';
  else if (/Mac OS X/i.test(s)) os = 'macOS';
  else if (/CrOS/i.test(s)) os = 'ChromeOS';
  else if (/Linux/i.test(s)) os = 'Linux';

  let browser = '—';
  let engine = '—';

  if (/Edg[A-Z]?\//.test(s)) {
    browser = 'Edge ' + ((m = s.match(/Edg[A-Z]?\/(\d+)/)) ? m[1] : '');
    engine = 'Blink';
  } else if (/OPR\//.test(s)) {
    browser = 'Opera ' + ((m = s.match(/OPR\/(\d+)/)) ? m[1] : '');
    engine = 'Blink';
  } else if (/SamsungBrowser\//.test(s)) {
    browser = 'Samsung ' + ((m = s.match(/SamsungBrowser\/(\d+)/)) ? m[1] : '');
    engine = 'Blink';
  } else if (/Firefox\//.test(s)) {
    browser = 'Firefox ' + ((m = s.match(/Firefox\/(\d+)/)) ? m[1] : '');
    engine = 'Gecko';
  } else if (/Chrome\//.test(s)) {
    browser = 'Chrome ' + ((m = s.match(/Chrome\/(\d+)/)) ? m[1] : '');
    engine = 'Blink';
  } else if (/Version\/[\d.]+.*Safari/.test(s)) {
    browser = 'Safari';
    engine = 'WebKit';
  } else if (/bot|crawl|spider|externalhit|curl|python|wget/i.test(s)) {
    browser = s.split('/')[0].slice(0, 24);
    engine = '—';
  }

  return { os, browser: browser.trim(), engine };
}

/** Человеческая подпись причины решения. */
function reasonLabel(why) {
  const w = String(why || '');
  const [head, tail] = w.split('|');
  const suffix = tail ? ' (' + reasonLabel(tail) + ')' : '';

  if (head === 'pass') return 'прошёл';
  if (head === 'allow') return 'в вайтлисте IP';
  if (head === 'key:missing') return 'нет ключа в ссылке';
  if (head === 'cookie') return 'cookie white' + suffix;
  if (head === 'sticky') return 'sticky по IP' + suffix;
  if (head === 'direct-white') return 'прямой заход в белый' + suffix;
  if (head === 'mode-white') return 'режим: всегда белая' + suffix;
  if (head === 'mode-black') return 'режим: всегда чёрная';
  if (head === 'cloak-off') return 'клоака выключена' + suffix;
  if (head.startsWith('bot:')) return 'бот, score ' + head.slice(4);
  if (head.startsWith('dc:')) return 'датацентр AS' + head.slice(3);
  if (head.startsWith('geo:')) return 'страна ' + head.slice(4);
  if (head.startsWith('device:')) return 'устройство ' + head.slice(7);
  if (head.startsWith('android:')) {
    const v = head.slice(8);
    return v === '?' ? 'Android: версия не определена' : 'Android ' + v + ' — старее минимума';
  }
  return w;
}

/**
 * Версия Android.
 *
 * В UA её больше нет: Chrome с 110 замораживает строку в «Android 10; K»
 * для всех версий 10+. Реальная версия приходит только в
 * Sec-CH-UA-Platform-Version — high-entropy hint, его надо запросить
 * заголовком Accept-CH, и тогда он появляется со ВТОРОГО запроса.
 *
 * null = версия неизвестна.
 */
function androidVersion(req) {
  const h = req.headers;

  const hint = (h.get('sec-ch-ua-platform-version') || '').replace(/"/g, '');
  const mh = hint.match(/^(\d+)/);
  if (mh) return Number(mh[1]);

  const ua = h.get('user-agent') || '';

  // маркер UA Reduction — любая версия 10+ выглядит одинаково
  if (/Android\s+10;\s*K\)/i.test(ua)) return null;

  const mu = ua.match(/Android[\s/]+(\d+)/i);
  if (mu) return Number(mu[1]);

  return null;
}

/* ---------- конфиг ---------- */

function csv(value) {
  return String(value || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Список IP из строки: разделители — запятая, пробел, перевод строки. */
function ipList(value) {
  if (Array.isArray(value)) {
    return value.map((s) => String(s).trim()).filter((s) => /^[0-9a-fA-F.:]+$/.test(s));
  }
  return String(value || '')
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => /^[0-9a-fA-F.:]+$/.test(s));
}

function bool(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  return !/^(off|false|0|no)$/i.test(String(value).trim());
}

function defaults(env) {
  return {
    whiteDir: env.WHITE_DIR || DEFAULT_WHITE_DIR,
    countries: csv(env.ALLOW_COUNTRIES).map((s) => s.toUpperCase()),
    devices: csv(env.ALLOW_DEVICES).map((s) => s.toLowerCase()),
    threshold: Number(env.BOT_THRESHOLD || 4) || 4,
    // weak | normal | strong
    protection: ['weak', 'strong'].includes(String(env.PROTECTION || '').toLowerCase())
      ? String(env.PROTECTION).toLowerCase()
      : 'normal',
    // 0 = не фильтровать. Например 14 = Android 14 и выше.
    minAndroid: Number(env.MIN_ANDROID || 0) || 0,
    // Что делать, если версию определить не удалось:
    //   pass  — пускать (UA после редукции врёт, но большинство таких — свежие)
    //   white — не пускать
    androidUnknown: String(env.ANDROID_UNKNOWN || 'pass').toLowerCase() === 'white' ? 'white' : 'pass',
    // auto | white | black. Старая переменная CLOAKING=off даёт режим white.
    mode: env.MODE || (bool(env.CLOAKING, true) ? 'auto' : 'white'),
    // IP, которые всегда получают чёрную в обход всех фильтров.
    allowIps: ipList(env.ALLOW_IPS),
    // Сколько дней хранить журнал событий. 1..90.
    historyDays: Number(env.HISTORY_DAYS || 7) || 7,
    // Ключ в ссылке: без него на чёрную не пускаем.
    keyParam: String(env.KEY_PARAM || '').trim(),
    keyValue: csv(env.KEY_VALUE),
    // Блокировать датацентры целиком. Выкл — только штраф к score.
    dcBlock: bool(env.DC_BLOCK, true),
  };
}

function normalizeMode(value, legacyCloaking) {
  const v = String(value || '').toLowerCase();
  if (v === 'auto' || v === 'white' || v === 'black') return v;
  return legacyCloaking === false ? 'white' : 'auto';
}

let configCache = { at: 0, value: null };

function normalizeConfig(env, stored) {
  const cfg = { ...defaults(env), ...(stored || {}) };
  cfg.whiteDir = String(cfg.whiteDir || DEFAULT_WHITE_DIR).replace(/\/+$/, '') || DEFAULT_WHITE_DIR;
  cfg.countries = (Array.isArray(cfg.countries) ? cfg.countries : csv(cfg.countries)).map((s) =>
    String(s).toUpperCase(),
  );
  cfg.devices = (Array.isArray(cfg.devices) ? cfg.devices : csv(cfg.devices)).map((s) =>
    String(s).toLowerCase(),
  );
  cfg.threshold = Number(cfg.threshold) || 4;
  cfg.protection = ['weak', 'strong'].includes(String(cfg.protection || '').toLowerCase())
    ? String(cfg.protection).toLowerCase()
    : 'normal';
  cfg.minAndroid = Number(cfg.minAndroid) || 0;
  cfg.androidUnknown = cfg.androidUnknown === 'white' ? 'white' : 'pass';
  cfg.mode = normalizeMode(cfg.mode, cfg.cloaking);
  cfg.allowIps = ipList(cfg.allowIps);
  cfg.historyDays = Math.min(Math.max(Number(cfg.historyDays) || 7, 1), 90);
  cfg.keyParam = String(cfg.keyParam || '').trim();
  cfg.keyValue = csv(Array.isArray(cfg.keyValue) ? cfg.keyValue.join(',') : cfg.keyValue);
  cfg.dcBlock = cfg.dcBlock !== false;
  delete cfg.cloaking;
  return cfg;
}

async function loadConfig(env) {
  const now = Date.now();
  if (configCache.value && now - configCache.at < CONFIG_TTL) return configCache.value;

  let stored = null;
  const raw = await kvGet(env, CONFIG_KEY);
  if (raw) {
    try {
      stored = JSON.parse(raw);
    } catch {
      stored = null;
    }
  }

  const cfg = normalizeConfig(env, stored);
  configCache = { at: now, value: cfg };
  return cfg;
}

/** Для тестов. */
export function __resetConfigCache() {
  configCache = { at: 0, value: null };
}

/* ---------- решение ---------- */

/**
 * Ключ в ссылке.
 *   null      — фильтр выключен
 *   cookie    — ключ уже предъявляли, cookie стоит
 *   ok        — ключ в текущем запросе
 *   missing   — ключа нет, на чёрную не пускаем
 */
function checkKey(url, req, cfg) {
  if (!cfg.keyParam || !cfg.keyValue.length) return null;

  const cookie = req.headers.get('cookie') || '';
  if (cookie.includes('_k=1')) return 'cookie';

  const value = url.searchParams.get(cfg.keyParam);
  if (value && cfg.keyValue.includes(value)) return 'ok';

  return 'missing';
}

function decide(req, cfg, key = null) {
  const score = botScore(req, cfg.protection);
  const country = String((req.cf && req.cf.country) || '').toUpperCase();
  const device = detectDevice(req);
  const base = { score, country, device };

  if (score >= cfg.threshold) return { ...base, variant: 'white', why: 'bot:' + score };
  if (key === 'missing') return { ...base, variant: 'white', why: 'key:missing' };
  if (cfg.dcBlock && isDatacenter(req)) {
    const cf = req.cf || {};
    return { ...base, variant: 'white', why: 'dc:' + (cf.asn || '?') };
  }
  if (cfg.countries.length && !cfg.countries.includes(country)) {
    return { ...base, variant: 'white', why: 'geo:' + (country || '??') };
  }
  if (cfg.devices.length && !deviceAllowed(cfg.devices, device)) {
    return { ...base, variant: 'white', why: 'device:' + device };
  }
  if (device === 'android' && cfg.minAndroid > 0) {
    const v = androidVersion(req);
    if (v === null) {
      if (cfg.androidUnknown === 'white') {
        return { ...base, variant: 'white', why: 'android:?' };
      }
    } else if (v < cfg.minAndroid) {
      return { ...base, variant: 'white', why: 'android:' + v };
    }
  }
  return { ...base, variant: 'black', why: 'pass' };
}

/* ---------- биндинги ---------- */

async function kvGet(env, key) {
  try {
    return env.KV ? await env.KV.get(key) : null;
  } catch {
    return null;
  }
}

async function kvPut(env, key, value, ttl) {
  try {
    if (!env.KV) return;
    if (ttl) await env.KV.put(key, value, { expirationTtl: ttl });
    else await env.KV.put(key, value);
  } catch {
    /* KV необязателен */
  }
}

async function kvDelete(env, key) {
  try {
    if (env.KV) await env.KV.delete(key);
  } catch {
    /* KV необязателен */
  }
}

async function getAsset(env, req) {
  if (!env.ASSETS) return null;
  try {
    return await env.ASSETS.fetch(req);
  } catch {
    return null;
  }
}

/**
 * Ассеты Cloudflare нормализуют URL и отвечают 307 на путь внутри той же папки:
 * `/dir/get.html` -> `/dir/get`. Если отдать такой редирект браузеру, в адресной
 * строке засветится путь белой папки. Поэтому разворачиваем редиректы сами.
 */
async function getAssetFollowing(env, url, req, max = 3) {
  let current = url;

  for (let i = 0; i < max; i += 1) {
    const r = await getAsset(env, new Request(current, req));
    if (!r) return null;

    if (r.status >= 300 && r.status < 400) {
      const location = r.headers.get('location');
      if (!location) return r;
      try {
        current = new URL(location, current);
      } catch {
        return r;
      }
      continue;
    }

    return r;
  }

  return null;
}

/* ---------- статистика ---------- */

let schemaState = { ready: false, error: null };

/**
 * D1 `exec()` с несколькими statement'ами в воркере ведёт себя ненадёжно,
 * поэтому каждую таблицу создаём отдельным prepare().run().
 */
async function ensureSchema(env) {
  if (!env.DB || schemaState.ready) return;

  for (const sql of SCHEMA_STATEMENTS) {
    try {
      await env.DB.prepare(sql).run();
    } catch (err) {
      schemaState = { ready: false, error: String((err && err.message) || err) };
      return;
    }
  }

  // Миграции не критичны: колонка могла появиться раньше.
  for (const sql of MIGRATIONS) {
    try {
      await env.DB.prepare(sql).run();
    } catch {
      /* уже есть */
    }
  }

  schemaState = { ready: true, error: null };
}

/** Для тестов. */
export function __resetSchemaCache() {
  schemaState = { ready: false, error: null };
}

function today() {
  return new Date().toISOString().slice(0, 10);
}

async function hashIp(value) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(buf).slice(0, 8))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function referrerHost(req, url) {
  const ref = req.headers.get('referer') || '';
  if (!ref) return 'direct';
  try {
    const host = new URL(ref).host;
    return host === url.host ? 'internal' : host || 'direct';
  } catch {
    return 'direct';
  }
}

const STATIC_EXT =
  /\.(css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|txt|xml|json|map|webmanifest|mp4|webm|mov|m4v|mp3|m4a|ogg|wav|pdf|zip|apk|xapk)$/i;

function isPage(url) {
  const p = url.pathname;
  if (p.startsWith('/__')) return false;
  if (p === '/') return true;
  return !STATIC_EXT.test(p);
}

async function record(env, req, url, d) {
  if (!env.DB) return;
  await ensureSchema(env);

  const day = today();
  const variant = d.variant === 'white' ? 'w' : 'b';
  const country = d.country || '??';

  try {
    await env.DB.prepare(
      `INSERT INTO hits (day, variant, country, device, reason, referrer, count)
       VALUES (?, ?, ?, ?, ?, ?, 1)
       ON CONFLICT(day, variant, country, device, reason, referrer)
       DO UPDATE SET count = count + 1`,
    )
      .bind(day, variant, country, d.device, d.why, referrerHost(req, url))
      .run();

    const ip = req.headers.get('cf-connecting-ip') || '';
    if (ip) {
      const hash = await hashIp(ip + ':' + day);
      await env.DB.prepare(
        'INSERT OR IGNORE INTO visitors (day, ip_hash, variant) VALUES (?, ?, ?)',
      )
        .bind(day, hash, variant)
        .run();
    }

    const cf = req.cf || {};
    const ua = parseUA(req.headers.get('user-agent'));
    const lang = (req.headers.get('accept-language') || '').split(',')[0].trim().slice(0, 24);

    await env.DB.prepare(
      `INSERT INTO events (ts, ip, asn, asn_org, country, city, device, os, browser, engine, lang, referrer, path, ua, score, variant, reason, query)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
      .bind(
        Date.now(),
        ip,
        cf.asn || 0,
        String(cf.asOrganization || '').slice(0, 64),
        country,
        String(cf.city || '').slice(0, 48),
        d.device,
        ua.os,
        ua.browser,
        ua.engine,
        lang,
        referrerHost(req, url),
        url.pathname.slice(0, 120),
        String(req.headers.get('user-agent') || '').slice(0, 180),
        d.score || 0,
        variant,
        d.why,
        url.search.replace(/^\?/, '').slice(0, 200),
      )
      .run();
  } catch {
    /* статистика не должна ломать выдачу */
  }
}

/* ---------- выдача вариантов ---------- */

/**
 * Ассеты сами нормализуют URL: `/dir/index.html` -> 301 на `/dir/`.
 * Поэтому просим только директорию, иначе получается петля редиректов.
 */
function whitePath(url, dir) {
  let base = url.pathname.startsWith(dir) ? url.pathname.slice(dir.length) : url.pathname;
  if (!base) base = '/';
  if (base.endsWith('/index.html')) base = base.slice(0, -'index.html'.length);
  if (!base) base = '/';
  return base === '/' ? dir + '/' : dir + base;
}

/**
 * Отладочный заголовок x-var показывает, какой вариант отдан.
 * Включается только переменной DEBUG_HEADERS=on, в проде её быть не должно.
 */
function mark(out, env, variant) {
  if (String(env.DEBUG_HEADERS || '') === 'on') out.headers.set('x-var', variant);
  return out;
}

async function serveWhite(req, env, url, cfg) {
  const dir = cfg.whiteDir;

  let r = await getAssetFollowing(env, new URL(whitePath(url, dir), url), req);

  // Фолбэк на index.html только для навигации. Иначе отсутствующий .css/.js
  // вернул бы HTML с кодом 200, и браузер молча ломал бы вёрстку.
  if (!r || r.status === 404) {
    const accept = req.headers.get('accept') || '';
    const navigation = accept.includes('text/html') && !STATIC_EXT.test(url.pathname);
    if (navigation) r = await getAssetFollowing(env, new URL(dir + '/', url), req);
  }

  if (!r) return new Response('ASSETS binding is missing', { status: 502 });

  if (r.status === 404) {
    const html = await kvGet(env, 'white:index');
    if (!html) return r;
    r = new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8' } });
  }

  const out = new Response(r.body, r);
  mark(out, env, 'w');
  out.headers.set('x-robots-tag', 'noindex');
  out.headers.append('set-cookie', '_c=1; Path=/; Max-Age=86400; SameSite=Lax');
  return out;
}

async function serveBlack(req, env, url) {
  const r = await getAssetFollowing(env, new URL(req.url), req);
  if (!r) return new Response('ASSETS binding is missing', { status: 502 });
  const out = new Response(r.body, r);
  return mark(out, env, 'b');
}

/* ---------- HTML ---------- */

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function page(title, body, wide) {
  return `<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${esc(title)}</title>
<style>
*{box-sizing:border-box}
body{margin:0;padding:32px 16px;background:#0f1115;color:#e7ebf1;font:15px/1.55 ui-sans-serif,system-ui,"Segoe UI",Roboto,sans-serif}
.w{max-width:760px;margin:0 auto}
.w.wide{max-width:1680px}
h1{font-size:20px;margin:0 0 4px}
h2{font-size:14px;text-transform:uppercase;letter-spacing:.08em;color:#8b95a5;margin:26px 0 10px}
.sub{color:#8b95a5;font-size:13px;margin:0 0 24px}
.card{background:#171a20;border:1px solid #262b34;border-radius:14px;padding:22px}
label{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#8b95a5;margin:0 0 6px}
input{width:100%;padding:11px 12px;border-radius:9px;border:1px solid #2b313b;background:#0f1216;color:#e7ebf1;font:inherit;margin-bottom:16px}
select{width:100%;padding:11px 12px;border-radius:9px;border:1px solid #2b313b;background:#0f1216;color:#e7ebf1;font:inherit;margin-bottom:16px}
textarea{width:100%;padding:11px 12px;border-radius:9px;border:1px solid #2b313b;background:#0f1216;color:#e7ebf1;font:13px/1.5 ui-monospace,Menlo,monospace;margin-bottom:16px;resize:vertical}
input:focus,select:focus,textarea:focus{outline:none;border-color:#3b6fe0}
.btn-ghost{background:#1b2029;border:1px solid #2b313b;color:#cfd6e2}
.btn-ghost:hover{filter:brightness(1.15)}
.btn-ghost.on{border-color:#3b6fe0;color:#e7ebf1;box-shadow:0 0 0 1px #3b6fe0 inset}
button{padding:12px 18px;border:0;border-radius:9px;background:#2f6bff;color:#fff;font:inherit;font-weight:600;cursor:pointer}
button:hover{filter:brightness(1.08)}
.row{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.note{margin:18px 0;padding:12px 14px;border-radius:9px;font-size:13px}
.ok{background:#12301f;border:1px solid #1f5f3a;color:#7ee2a8}
.warn{background:#2e2412;border:1px solid #5f4a1f;color:#e2c37e}
.bad{background:#311414;border:1px solid #6b2020;color:#f0a0a0}
.hint{color:#8b95a5;font-size:12px;margin:-8px 0 16px}
a{color:#6f9cff}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:500;color:#8b95a5;font-size:11px;text-transform:uppercase;letter-spacing:.06em;padding:6px 8px;border-bottom:1px solid #262b34}
td{padding:7px 8px;border-bottom:1px solid #1c2027}
td.n{text-align:right;font-variant-numeric:tabular-nums;font-family:ui-monospace,Menlo,monospace}
.big{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:8px}
.kpi{flex:1;min-width:130px;background:#171a20;border:1px solid #262b34;border-radius:12px;padding:14px 16px}
.kpi b{display:block;font-size:24px;margin-top:4px}
.stats{display:grid;grid-template-columns:repeat(8,minmax(0,1fr));border:1px solid #262b34;border-radius:12px;overflow:hidden;background:#12151a;margin:0 0 18px}
.stat{padding:12px 14px;border-right:1px solid #1c2027}
.stat:last-child{border-right:0}
.stat span{display:block;font-size:10.5px;text-transform:uppercase;letter-spacing:.06em;color:#8b95a5;margin-bottom:2px;white-space:nowrap}
.stat b{font-size:21px;font-variant-numeric:tabular-nums;font-weight:600}
@media (max-width:1200px){.stats{grid-template-columns:repeat(4,minmax(0,1fr))}.stat:nth-child(4){border-right:0}}
@media (max-width:640px){.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.stat:nth-child(2n){border-right:0}}
.tab{display:flex;gap:8px;margin:0 0 20px}
.tab a{padding:8px 14px;border-radius:8px;background:#171a20;border:1px solid #262b34;text-decoration:none;font-size:14px}
.tab a.on{border-color:#3b6fe0;color:#e7ebf1}
.daypick input{width:auto;margin:0;padding:8px 10px;font-size:14px;color-scheme:dark}
.switch{display:flex;align-items:center;gap:10px;margin:0 0 18px;font-size:14px}
.switch input{width:auto;margin:0}
.checks{display:flex;flex-wrap:wrap;gap:10px 20px;margin:4px 0 10px}
.checks label{display:flex;align-items:center;gap:7px;margin:0;font-size:14px;letter-spacing:0;text-transform:none;color:#e7ebf1}
.checks input{width:auto;margin:0;accent-color:#2f6bff}
.tbl{overflow-x:auto;border:1px solid #262b34;border-radius:12px;background:#12151a}
.tbl table{min-width:1080px;font-size:12.5px;border-collapse:collapse;width:100%}
.tbl th{white-space:nowrap;background:#151920;position:sticky;top:0}
.tbl td{white-space:nowrap;vertical-align:top;padding:6px 10px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.dim{color:#8b95a5;font-size:11px}
.badge{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.05em}
.badge-b{background:#12301f;color:#7ee2a8;border:1px solid #1f5f3a}
.badge-w{background:#311414;color:#f0a0a0;border:1px solid #6b2020}
tr.pass td{background:rgba(46,160,90,.045)}
tr.fail td{background:rgba(200,60,60,.045)}
.legend{display:flex;gap:16px;align-items:center;font-size:12px;color:#8b95a5;margin:0 0 12px;flex-wrap:wrap}
.pager{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:16px;font-size:14px}
.pager a{padding:6px 11px;border-radius:8px;background:#171a20;border:1px solid #262b34;text-decoration:none;font-size:13px}
.pager a.on{border-color:#3b6fe0;color:#e7ebf1}
.pager .grow{flex:1}
.pager-label,.pager-info{color:#8b95a5;font-size:13px}
</style>
</head>
<body><div class="w${wide ? ' wide' : ''}">${body}</div></body>
</html>`;
}

function nav(token) {
  const q = '?k=' + encodeURIComponent(token || '');
  return `<div class="tab">
<a href="/__admin${q}">Настройки</a>
<a href="/__events${q}">Статистика</a>
<a href="/__diag${q}">Диагностика</a>
</div>`;
}

/* ---------- админка ---------- */

function adminHtml(cfg, hasKV, saved, failed, token, myIp) {
  const q = encodeURIComponent(token || '');
  return page(
    'edge router · настройки',
    `
<h1>Настройки роутинга</h1>
<p class="sub">Чёрная версия отдаётся только при совпадении всех условий.</p>
${nav(token)}
${saved ? '<div class="note ok">Сохранено. Применится в течение 15 секунд.</div>' : ''}
${failed ? '<div class="note bad">Не сохранено: KV не привязан, сохранять некуда.</div>' : ''}
${hasKV ? '' : '<div class="note warn">KV не привязан — настройки не сохранятся, тумблер не заработает.</div>'}
${token ? '' : '<div class="note bad">ADMIN_TOKEN не задан. Эта страница, статистика и диагностика открыты любому, кто знает адрес. Поставь токен перед запуском.</div>'}

<form class="card" method="post" action="/__admin?k=${esc(q)}">
  <label for="mode">Режим</label>
  <select id="mode" name="mode">
    <option value="auto" ${cfg.mode === 'auto' ? 'selected' : ''}>Авто — работают фильтры</option>
    <option value="white" ${cfg.mode === 'white' ? 'selected' : ''}>Всегда белая — все на белый сайт</option>
    <option value="black" ${cfg.mode === 'black' ? 'selected' : ''}>Всегда чёрная — для проверки</option>
  </select>
  <p class="hint">«Всегда чёрная» — только для проверки лендинга: боты и краулеры тоже увидят чёрный сайт. Не оставлять включённым.</p>

  <label for="countries">Страны (ISO-2, через запятую)</label>
  <input id="countries" name="countries" value="${esc(cfg.countries.join(', '))}" placeholder="IT, ES" autocomplete="off">
  <p class="hint">Пусто — пускаем все страны.</p>

  <label>Устройства</label>
  <div class="checks">
    ${[
      ['android', 'Android'],
      ['ios', 'iOS'],
      ['windows', 'Windows'],
      ['mac', 'macOS'],
      ['linux', 'Linux'],
      ['desktop', 'Любой десктоп'],
      ['mobile', 'Другой мобильный'],
      ['unknown', 'Не определилось'],
    ]
      .map(
        ([value, title]) =>
          `<label><input type="checkbox" name="devices" value="${value}" ${cfg.devices.includes(value) ? 'checked' : ''}> ${title}</label>`,
      )
      .join('')}
  </div>
  <p class="hint">Ничего не выбрано — пускаем все. «Любой десктоп» = Windows + macOS + Linux.</p>

  <label for="protection">Защита</label>
  <select id="protection" name="protection">
    <option value="weak" ${cfg.protection === 'weak' ? 'selected' : ''}>Слабая — только явные боты по User-Agent</option>
    <option value="normal" ${cfg.protection === 'normal' ? 'selected' : ''}>Обычная — UA + датацентры + заголовки</option>
    <option value="strong" ${cfg.protection === 'strong' ? 'selected' : ''}>Сильная — плюс проверка признаков навигации</option>
  </select>
  <p class="hint">Сильная режет антивирусные сканеры и headless-браузеры, но может отсечь часть живых: старый браузер без sec-fetch-* уйдёт на белую.</p>

  <div class="switch">
    <input type="checkbox" id="dcBlock" name="dcBlock" ${cfg.dcBlock ? 'checked' : ''}>
    <label for="dcBlock" style="margin:0;text-transform:none;font-size:14px;letter-spacing:0;color:#e7ebf1">
      Блокировать датацентры целиком
      <span class="hint" style="display:inline">(VPN и хостинги уходят на белую; себя добавляй в вайтлист IP)</span>
    </label>
  </div>

  <div class="row">
    <div>
      <label for="threshold">Порог бота</label>
      <input id="threshold" name="threshold" type="number" min="1" max="20" value="${esc(cfg.threshold)}">
    </div>
    <div>
      <label for="minAndroid">Минимальный Android</label>
      <input id="minAndroid" name="minAndroid" type="number" min="0" max="20" value="${esc(cfg.minAndroid)}">
    </div>
  </div>
  <p class="hint">0 — не фильтровать. 14 — Android 14 и новее, остальные уходят на белую.</p>

  <label for="androidUnknown">Если версия Android не определилась</label>
  <select id="androidUnknown" name="androidUnknown">
    <option value="pass" ${cfg.androidUnknown === 'pass' ? 'selected' : ''}>Пускаем на чёрную</option>
    <option value="white" ${cfg.androidUnknown === 'white' ? 'selected' : ''}>Не пускаем — на белую</option>
  </select>
  <p class="hint">Chrome 110+ замораживает версию в UA в «Android 10», поэтому у большинства современных устройств версия определяется только со второго запроса. «Пускаем» — практичнее.</p>
  <label for="keyParam">Ключ в ссылке — параметр</label>
  <input id="keyParam" name="keyParam" value="${esc(cfg.keyParam)}" placeholder="utm_term" autocomplete="off">
  <p class="hint">Пусто — проверка выключена. Ссылка без этого параметра уводит на белую.</p>

  <div class="row">
    <div>
      <label for="keyValue">Ключ в ссылке — значение</label>
      <input id="keyValue" name="keyValue" value="${esc(cfg.keyValue.join(', '))}" placeholder="81" autocomplete="off">
    </div>
    <div></div>
  </div>
  <p class="hint">Несколько значений — через запятую. После первого успешного захода ставится cookie на 7 дней, чтобы внутренние переходы не теряли чёрную.</p>

  <div class="row">
    <div>
      <label for="whiteDir">Путь белого сайта</label>
      <input id="whiteDir" name="whiteDir" value="${esc(cfg.whiteDir)}" autocomplete="off">
    </div>
    <div>
      <label for="historyDays">Глубина истории, дней</label>
      <input id="historyDays" name="historyDays" type="number" min="1" max="90" value="${esc(cfg.historyDays)}">
    </div>
  </div>
  <p class="hint">Сколько дней хранить журнал. События старше удаляются автоматически, от 1 до 90.</p>

  <label for="allowIps">Вайтлист IP — всегда чёрная</label>
  <textarea id="allowIps" name="allowIps" rows="3" spellcheck="false" placeholder="1.2.3.4">${esc(cfg.allowIps.join('\n'))}</textarea>
  <p class="hint">Один IP на строку. Эти адреса видят чёрную в обход всех фильтров и sticky. Твой текущий IP: <b>${esc(myIp || 'неизвестен')}</b>.</p>

  <button type="submit">Сохранить</button>
</form>

<form method="post" action="/__admin?k=${esc(q)}" style="margin:-6px 0 0">
  <input type="hidden" name="action" value="addIp">
  <button type="submit" class="btn-ghost">Добавить мой IP${myIp ? ' — ' + esc(myIp) : ''}</button>
</form>

<p class="sub" style="margin-top:18px">
  Мой IP: <a href="/__ctl?k=${esc(q)}&reset=1">сбросить sticky и cookie</a>
  · <a href="/__ctl?k=${esc(q)}&w=1">принудительно белая</a>
</p>
`,
  );
}

/**
 * Номера страниц: до семи рисуем все, дальше — первую, соседние и последнюю
 * с многоточиями.
 */
function pagerNumbers(current, pages, href) {
  if (pages <= 1) return '';

  const items = [];
  if (pages <= 7) {
    for (let i = 1; i <= pages; i += 1) items.push(i);
  } else {
    items.push(1);
    const from = Math.max(2, current - 1);
    const to = Math.min(pages - 1, current + 1);
    if (from > 2) items.push('…');
    for (let i = from; i <= to; i += 1) items.push(i);
    if (to < pages - 1) items.push('…');
    items.push(pages);
  }

  return items
    .map((item) =>
      item === '…'
        ? '<span class="dim">…</span>'
        : `<a class="${item === current ? 'on' : ''}" href="${href(item)}">${item}</a>`,
    )
    .join('');
}

async function saveConfig(env, cfg) {
  const payload = {
    whiteDir: cfg.whiteDir,
    countries: cfg.countries,
    devices: cfg.devices,
    threshold: cfg.threshold,
    protection: cfg.protection,
    minAndroid: cfg.minAndroid,
    androidUnknown: cfg.androidUnknown,
    mode: cfg.mode,
    allowIps: cfg.allowIps,
    historyDays: cfg.historyDays,
    keyParam: cfg.keyParam,
    keyValue: cfg.keyValue,
    dcBlock: cfg.dcBlock,
  };
  await kvPut(env, CONFIG_KEY, JSON.stringify(payload));
  __resetConfigCache();
}

async function admin(req, env, url, cfg) {
  if (!authorized(env, url)) return new Response('403', { status: 403 });

  const myIp = req.headers.get('cf-connecting-ip') || '';
  const q = encodeURIComponent(env.ADMIN_TOKEN || '');

  if (req.method === 'POST') {
    const form = await req.formData();
    const action = String(form.get('action') || '');

    if (!env.KV) {
      return Response.redirect(url.origin + url.pathname + '?k=' + q + '&failed=1', 303);
    }

    let next;
    if (action === 'addIp') {
      next = {
        ...cfg,
        allowIps: myIp && !cfg.allowIps.includes(myIp) ? [...cfg.allowIps, myIp] : cfg.allowIps,
      };
    } else {
      next = {
        whiteDir: String(form.get('whiteDir') || cfg.whiteDir).trim(),
        countries: csv(String(form.get('countries') || '')).map((s) => s.toUpperCase()),
        devices: form
          .getAll('devices')
          .flatMap((v) => csv(String(v)))
          .map((s) => s.toLowerCase()),
        threshold: Number(form.get('threshold') || cfg.threshold) || 4,
        protection: ['weak', 'strong'].includes(String(form.get('protection') || '').toLowerCase())
          ? String(form.get('protection')).toLowerCase()
          : 'normal',
        minAndroid: Number(form.get('minAndroid') || 0) || 0,
        androidUnknown: form.get('androidUnknown') === 'white' ? 'white' : 'pass',
        mode: normalizeMode(form.get('mode'), true),
        allowIps: ipList(String(form.get('allowIps') || '')),
        historyDays: Math.min(Math.max(Number(form.get('historyDays') || 7) || 7, 1), 90),
        keyParam: String(form.get('keyParam') || '').trim(),
        keyValue: csv(String(form.get('keyValue') || '')),
        dcBlock: form.get('dcBlock') === 'on',
      };
    }

    await saveConfig(env, next);
    return Response.redirect(url.origin + url.pathname + '?k=' + q + '&saved=1', 303);
  }

  return new Response(
    adminHtml(
      cfg,
      !!env.KV,
      url.searchParams.get('saved'),
      url.searchParams.get('failed'),
      env.ADMIN_TOKEN,
      myIp,
    ),
    { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } },
  );
}

/* ---------- статистика ---------- */

/** Сводка за день для верхней панели страницы событий. */
async function dayStats(env, day) {
  const one = async (sql) => {
    try {
      const res = await env.DB.prepare(sql).bind(day).all();
      return res.results || [];
    } catch {
      return [];
    }
  };

  const totals = await one('SELECT variant, SUM(count) AS c FROM hits WHERE day = ? GROUP BY variant');
  // Причина может быть составной: 'mode-white|bot:8', 'cookie|bot:6' и т.п.
  const bots = await one("SELECT SUM(count) AS c FROM hits WHERE day = ? AND reason LIKE '%bot:%'");
  const uniqVariant = await one('SELECT variant, COUNT(*) AS c FROM visitors WHERE day = ? GROUP BY variant');

  const w = Number((totals.find((r) => r.variant === 'w') || {}).c || 0);
  const b = Number((totals.find((r) => r.variant === 'b') || {}).c || 0);
  const total = w + b;

  const uniqBlack = Number((uniqVariant.find((r) => r.variant === 'b') || {}).c || 0);
  const uniqWhite = Number((uniqVariant.find((r) => r.variant === 'w') || {}).c || 0);

  return {
    total,
    black: b,
    white: w,
    quality: total ? Math.round((b / total) * 100) : 0,
    bots: Number((bots[0] || {}).c || 0),
    uniq: uniqBlack + uniqWhite,
    uniqBlack,
    uniqWhite,
  };
}

/* ---------- журнал событий ---------- */

function flag(country) {
  const c = String(country || '').toUpperCase();
  if (!/^[A-Z]{2}$/.test(c)) return '';
  const base = 0x1f1e6;
  return String.fromCodePoint(base + c.charCodeAt(0) - 65, base + c.charCodeAt(1) - 65);
}

function fmtTime(ts) {
  const d = new Date(Number(ts) || 0);
  const p = (n) => String(n).padStart(2, '0');
  return `${p(d.getUTCDate())}.${p(d.getUTCMonth() + 1)} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}`;
}

let lastPrune = 0;
function pruneEvents(env, days = 7) {
  const now = Date.now();
  if (now - lastPrune < 60000) return;
  lastPrune = now;
  try {
    const p = env.DB.prepare('DELETE FROM events WHERE ts < ?')
      .bind(now - Math.min(Math.max(days, 1), 90) * 86400000)
      .run();
    if (p && p.catch) p.catch(() => {});
  } catch {
    /* не критично */
  }
}

/**
 * Ячейка «Метка»: если настроен ключ — показываем его значение из ссылки.
 * Если ключа нет, но в ссылке были параметры, показываем их начало.
 */
function keyCell(row, cfg) {
  const query = String(row.query || '').replace(/^\?/, '');

  if (cfg.keyParam && query) {
    const value = new URLSearchParams(query).get(cfg.keyParam);
    if (value) return `${esc(cfg.keyParam)}=${esc(value)}`;
  }

  if (!query) return '<span class="dim">—</span>';

  const short = query.slice(0, 32);
  return `<span class="dim" title="${esc(query)}">${esc(short)}${query.length > short.length ? '…' : ''}</span>`;
}

async function eventsPage(req, env, url, cfg) {
  if (!authorized(env, url)) return new Response('403', { status: 403 });

  const head = '<h1>Статистика и события</h1>';

  if (!env.DB) {
    return new Response(
      page(
        'edge router · события',
        `${head}${nav(env.ADMIN_TOKEN)}
<div class="note warn">D1 не привязан — журнал недоступен.</div>`,
        true,
      ),
      { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } },
    );
  }

  await ensureSchema(env);
  if (!schemaState.ready) {
    return new Response(
      page(
        'edge router · события',
        `${head}${nav(env.ADMIN_TOKEN)}
<div class="note warn">Не удалось создать таблицы в D1: ${esc(schemaState.error || 'неизвестная ошибка')}<br><br>
Создай вручную:<br><code>npx wrangler d1 execute cloak-stats --remote --file=./schema.sql</code></div>`,
        true,
      ),
      { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } },
    );
  }

  const q = '?k=' + encodeURIComponent(env.ADMIN_TOKEN || '');
  const todayStr = new Date().toISOString().slice(0, 10);

  const rawDay = url.searchParams.get('day') || '';
  const day =
    /^\d{4}-\d{2}-\d{2}$/.test(rawDay) && !Number.isNaN(Date.parse(rawDay + 'T00:00:00Z'))
      ? rawDay
      : todayStr;

  const start = Date.parse(day + 'T00:00:00Z');
  const end = start + 86400000;

  if (req.method === 'POST') {
    const form = await req.formData();
    const action = String(form.get('action') || '');
    try {
      if (action === 'clearAll') {
        await env.DB.prepare('DELETE FROM events').run();
        await env.DB.prepare('DELETE FROM hits').run();
        await env.DB.prepare('DELETE FROM visitors').run();
      } else if (action === 'clearDay') {
        await env.DB.prepare('DELETE FROM events WHERE ts >= ? AND ts < ?').bind(start, end).run();
        await env.DB.prepare('DELETE FROM hits WHERE day = ?').bind(day).run();
        await env.DB.prepare('DELETE FROM visitors WHERE day = ?').bind(day).run();
      }
    } catch {
      /* не критично */
    }
    const suffix = day === todayStr ? '' : '&day=' + day;
    return Response.redirect(url.origin + '/__events' + q + suffix, 303);
  }

  const stats = await dayStats(env, day);

  let dayRows = [];
  try {
    dayRows =
      (
        await env.DB.prepare(
          `SELECT date(ts / 1000, 'unixepoch') AS d, COUNT(*) AS c FROM events GROUP BY d ORDER BY d DESC LIMIT ${cfg.historyDays}`,
        ).all()
      ).results || [];
  } catch {
    dayRows = [];
  }

  const dayMap = new Map(
    dayRows.filter((r) => /^\d{4}-\d{2}-\d{2}$/.test(String(r.d || ''))).map((r) => [r.d, r.c]),
  );
  if (!dayMap.has(day)) dayMap.set(day, 0);

  const yesterday = new Date(start - 86400000).toISOString().slice(0, 10);
  const chips = [...dayMap.entries()]
    .sort((a, b) => (a[0] < b[0] ? 1 : -1))
    .map(([d, count]) => {
      const label =
        d === todayStr ? 'Сегодня' : d === yesterday ? 'Вчера' : `${d.slice(8)}.${d.slice(5, 7)}`;
      return `<a class="${d === day ? 'on' : ''}" href="/__events${q}&day=${d}">${label} <span class="dim">${count}</span></a>`;
    })
    .join('');

  const v = url.searchParams.get('v');
  const c = (url.searchParams.get('c') || '').toUpperCase();

  const PER_PAGE = [50, 100, 200];
  const perPageRaw = Number(url.searchParams.get('limit'));
  const perPage = PER_PAGE.includes(perPageRaw) ? perPageRaw : 50;
  let pageNo = Math.max(1, Number(url.searchParams.get('p')) || 1);

  const where = ['ts >= ?', 'ts < ?'];
  const params = [start, end];
  if (v === 'b' || v === 'w') {
    where.push('variant = ?');
    params.push(v);
  }
  if (/^[A-Z]{2}$/.test(c)) {
    where.push('country = ?');
    params.push(c);
  }

  const whereSql = where.join(' AND ');

  let total = 0;
  try {
    const counted = await env.DB.prepare('SELECT COUNT(*) AS c FROM events WHERE ' + whereSql)
      .bind(...params)
      .all();
    total = Number((counted.results && counted.results[0] && counted.results[0].c) || 0);
  } catch {
    total = 0;
  }

  const pages = Math.max(1, Math.ceil(total / perPage));
  pageNo = Math.min(pageNo, pages);
  const offset = (pageNo - 1) * perPage;

  let rows = [];
  let dbError = null;
  try {
    rows = (
      await env.DB.prepare(
        `SELECT * FROM events WHERE ${whereSql} ORDER BY ts DESC LIMIT ? OFFSET ?`,
      )
        .bind(...params, perPage, offset)
        .all()
    ).results || [];
  } catch (err) {
    dbError = String((err && err.message) || err);
  }
  pruneEvents(env, cfg.historyDays);

  const link = (extra) => `/__events${q}&day=${day}${extra}`;
  const filterQuery = (v === 'b' || v === 'w' ? '&v=' + v : '') + (c ? '&c=' + c : '');
  const pageHref = (n) =>
    `/__events${q}&day=${day}${filterQuery}&limit=${perPage}&p=${n}`;

  const pager = pagerNumbers(pageNo, pages, pageHref);

  const body = rows.length
    ? rows
        .map((r) => {
          const pass = r.variant === 'b';
          return `<tr class="${pass ? 'pass' : 'fail'}">
<td class="mono">${fmtTime(r.ts)}</td>
<td class="mono">${esc(r.ip)}</td>
<td class="mono">AS${esc(r.asn)}<div class="dim">${esc(r.asn_org)}</div></td>
<td>${flag(r.country)} ${esc(r.country)}<div class="dim">${esc(r.city)}</div></td>
<td>${esc(r.os)}</td>
<td>${esc(r.browser)}<div class="dim">${esc(r.engine)}</div></td>
<td class="dim">${esc(r.lang)}</td>
<td class="dim">${esc(r.referrer)}</td>
<td class="mono dim">${esc(r.path)}</td>
<td class="mono">${keyCell(r, cfg)}</td>
<td><span class="badge ${pass ? 'badge-b' : 'badge-w'}">${pass ? 'BLACK' : 'WHITE'}</span></td>
<td>${esc(reasonLabel(r.reason))}</td>
</tr>`;
        })
        .join('')
    : '<tr><td colspan="12" class="dim">За этот день записей нет.</td></tr>';

  return new Response(
    page(
      'edge router · события',
      `${head}
<p class="sub">UTC. День ${esc(day)}, страница ${pageNo} из ${pages}, всего записей: ${total}. Старше ${cfg.historyDays} дней удаляется автоматически.</p>
${nav(env.ADMIN_TOKEN)}
<div class="stats">
  <div class="stat"><span>Переходы</span><b>${stats.total}</b></div>
  <div class="stat"><span>Чёрная</span><b>${stats.black}</b></div>
  <div class="stat"><span>Белая</span><b>${stats.white}</b></div>
  <div class="stat"><span>Качество</span><b>${stats.quality}%</b></div>
  <div class="stat"><span>Боты</span><b>${stats.bots}</b></div>
  <div class="stat"><span>Уники</span><b>${stats.uniq}</b></div>
  <div class="stat"><span>Уники чёрной</span><b>${stats.uniqBlack}</b></div>
  <div class="stat"><span>Уники белой</span><b>${stats.uniqWhite}</b></div>
</div>
${dbError ? `<div class="note warn">Ошибка D1: ${esc(dbError)}</div>` : ''}
<div style="display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:0 0 16px">
  <div class="tab days" style="flex-wrap:wrap;margin:0">${chips}</div>
  <form method="get" action="/__events" class="daypick" style="margin-left:auto">
    <input type="hidden" name="k" value="${esc(env.ADMIN_TOKEN || '')}">
    <input type="date" name="day" value="${day}" max="${todayStr}" onchange="this.form.submit()">
  </form>
  <button type="button" id="auto" class="btn-ghost" title="Обновлять сводку и журнал каждые 10 секунд">Автообновление: выкл</button>
</div>
<div class="legend">
  <span>Фильтр:</span>
  <a href="${link('')}">все</a>
  <a href="${link('&v=b')}">black</a>
  <a href="${link('&v=w')}">white</a>
  ${c ? `<span>страна ${esc(c)} · <a href="${link(v === 'b' || v === 'w' ? '&v=' + v : '')}">сбросить</a></span>` : ''}
  <span>BLACK — прошёл все фильтры, WHITE — ушёл на белую.</span>
</div>
<div class="tbl"><table>
<tr><th>Время</th><th>IP</th><th>ASN</th><th>Страна</th><th>ОС</th><th>Браузер</th><th>Языки</th><th>Источник</th><th>Путь</th><th>Метка</th><th>Вариант</th><th>Причина</th></tr>
${body}
</table></div>
<div class="pager">
  <span class="pager-label">Показать:</span>
  ${PER_PAGE.map(
    (n) =>
      `<a class="${n === perPage ? 'on' : ''}" href="/__events${q}&day=${day}${filterQuery}&limit=${n}">${n}</a>`,
  ).join('')}
  <span class="grow"></span>
  ${pager}
  <span class="pager-info">стр. ${pageNo} из ${pages}</span>
</div>
<div style="display:flex;gap:10px;margin-top:18px;flex-wrap:wrap">
  <form method="post" action="/__events${q}&day=${day}" onsubmit="return confirm('Удалить события за ${esc(day)}?')">
    <button type="submit" name="action" value="clearDay" class="btn-ghost">Очистить этот день</button>
  </form>
  <form method="post" action="/__events${q}" onsubmit="return confirm('Удалить всю историю событий?')">
    <button type="submit" name="action" value="clearAll" class="btn-ghost">Очистить всю историю</button>
  </form>
</div>
<script>
(function () {
  var KEY = 'tt_auto_refresh';
  var PERIOD = 10000;
  var btn = document.getElementById('auto');
  if (!btn) return;

  var timer = null;

  function label(on) {
    btn.textContent = 'Автообновление: ' + (on ? 'вкл' : 'выкл');
    btn.classList.toggle('on', on);
  }

  function swap(html) {
    var doc = new DOMParser().parseFromString(html, 'text/html');
    ['.stats', '.days', '.legend', '.tbl', '.pager'].forEach(function (sel) {
      var fresh = doc.querySelector(sel);
      var current = document.querySelector(sel);
      if (fresh && current) current.innerHTML = fresh.innerHTML;
    });
  }

  function refresh() {
    if (document.hidden) return;
    fetch(location.href, { cache: 'no-store' })
      .then(function (r) { return r.text(); })
      .then(swap)
      .catch(function () {});
  }

  function set(on) {
    try { localStorage.setItem(KEY, on ? '1' : '0'); } catch (e) { /* приватный режим */ }
    label(on);
    if (timer) { clearInterval(timer); timer = null; }
    if (on) { timer = setInterval(refresh, PERIOD); refresh(); }
  }

  btn.addEventListener('click', function () {
    var on = false;
    try { on = localStorage.getItem(KEY) === '1'; } catch (e) { /* игнор */ }
    set(!on);
  });

  var saved = false;
  try { saved = localStorage.getItem(KEY) === '1'; } catch (e) { /* игнор */ }
  if (saved) set(true); else label(false);
})();
</script>`,
      true,
    ),
    { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } },
  );
}

/* ---------- служебное ---------- */

function json(obj) {
  return new Response(JSON.stringify(obj, null, 2), {
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function authorized(env, url) {
  if (!env.ADMIN_TOKEN) return true;
  return url.searchParams.get('k') === env.ADMIN_TOKEN;
}

async function diag(req, env, url, cfg) {
  if (!authorized(env, url)) return new Response('403', { status: 403 });

  const d = decide(req, cfg, checkKey(url, req, cfg));
  if (cfg.mode === 'black') {
    d.variant = 'black';
    d.why = 'mode-black';
  } else if (cfg.mode === 'white') {
    d.variant = 'white';
    d.why = 'mode-white|' + d.why;
  }

  return json({
    bindings: { ASSETS: !!env.ASSETS, KV: !!env.KV, DB: !!env.DB },
    config: cfg,
    request: {
      path: url.pathname,
      asn: req.cf && req.cf.asn,
      country: req.cf && req.cf.country,
      device: detectDevice(req),
      android: androidVersion(req),
      referrer: referrerHost(req, url),
      ua: req.headers.get('user-agent'),
    },
    score: botScore(req, cfg.protection),
    decision: d,
    schema: schemaState,
  });
}

async function ctl(req, env, url) {
  if (!authorized(env, url)) return new Response('403', { status: 403 });

  const ip = req.headers.get('cf-connecting-ip') || '';

  // reset: убрать sticky по IP и заодно погасить cookie _c
  if (url.searchParams.get('reset')) {
    await kvDelete(env, 'ip:' + ip);
    return new Response(`ok ${ip} -> сброшено`, {
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'set-cookie': '_c=; Path=/; Max-Age=0; SameSite=Lax',
      },
    });
  }

  const w = url.searchParams.get('w') || '0';
  await kvPut(env, 'ip:' + ip, w, 3600);
  return new Response(`ok ${ip} -> ${w === '1' ? 'white' : 'black'}`, {
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  });
}

/* ---------- вход ---------- */

export default {
  async fetch(req, env, ctx) {
    const url = new URL(req.url);
    const cfg = await loadConfig(env);

    if (url.pathname === '/__diag') return diag(req, env, url, cfg);
    if (url.pathname === '/__admin') return admin(req, env, url, cfg);
    if (url.pathname === '/__events') return eventsPage(req, env, url, cfg);

    // Статистика переехала на страницу событий — старые закладки ведём туда.
    if (url.pathname === '/__stats') {
      const k = url.searchParams.get('k');
      return Response.redirect(
        url.origin + '/__events' + (k ? '?k=' + encodeURIComponent(k) : ''),
        302,
      );
    }
    if (url.pathname === '/__ctl') return ctl(req, env, url);

    // Служебные файлы всегда отдаём из корня, независимо от варианта:
    // robots.txt, отданный как HTML, ломает индексацию.
    if (url.pathname === '/robots.txt' || url.pathname === '/sitemap.xml') {
      const service = await getAsset(env, req);
      if (service) return service;
    }

    const dir = cfg.whiteDir;
    const ip = req.headers.get('cf-connecting-ip') || '';
    const cookie = req.headers.get('cookie') || '';

    const key = checkKey(url, req, cfg);
    let d = decide(req, cfg, key);
    const base = d.why;
    const directWhite = url.pathname === dir || url.pathname.startsWith(dir + '/');

    if (directWhite) {
      d = { ...d, variant: 'white', why: 'direct-white|' + base };
    } else if (cfg.mode === 'black') {
      // Принудительно чёрная: для проверки лендинга без VPN.
      d = { ...d, variant: 'black', why: 'mode-black' };
    } else if (cfg.mode === 'white') {
      d = { ...d, variant: 'white', why: 'mode-white|' + base };
    } else if (ip && cfg.allowIps.includes(ip)) {
      // Вайтлист: свой IP всегда видит чёрную, фильтры не применяются.
      d = { ...d, variant: 'black', why: 'allow' };
    } else if (cookie.includes('_c=1')) {
      d = { ...d, variant: 'white', why: 'cookie|' + base };
    } else if (ip && (await kvGet(env, 'ip:' + ip)) === '1') {
      d = { ...d, variant: 'white', why: 'sticky|' + base };
    } else if (d.variant === 'white' && ip && d.why.startsWith('bot')) {
      await kvPut(env, 'ip:' + ip, '1', STICKY_TTL);
    }

    if (isPage(url)) {
      const p = record(env, req, url, d);
      if (ctx && ctx.waitUntil) ctx.waitUntil(p);
      else await p;
    }

    const res =
      d.variant === 'white'
        ? await serveWhite(req, env, url, cfg)
        : await serveBlack(req, env, url);

    // Просим браузер присылать реальную версию Android. Chrome отдаёт её
    // со следующего запроса на этот origin — в первом её нет.
    try {
      res.headers.set('accept-ch', 'Sec-CH-UA-Platform-Version');
      if (key === 'ok' && d.variant === 'black') {
        // Ключ предъявлен — запоминаем, чтобы внутренние переходы не теряли чёрную.
        res.headers.append('set-cookie', '_k=1; Path=/; Max-Age=604800; SameSite=Lax');
      }
    } catch {
      /* заголовки неизменяемы — не критично */
    }

    return res;
  },
};
