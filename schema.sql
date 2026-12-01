-- Схема статистики. Воркер создаёт эти таблицы сам при первом запросе,
-- но если автосоздание не сработало — можно применить вручную:
--
--   npx wrangler d1 execute cloak-stats --remote --file=./schema.sql

CREATE TABLE IF NOT EXISTS hits (
  day TEXT NOT NULL,
  variant TEXT NOT NULL,
  country TEXT NOT NULL,
  device TEXT NOT NULL,
  reason TEXT NOT NULL,
  referrer TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, variant, country, device, reason, referrer)
);

CREATE TABLE IF NOT EXISTS visitors (
  day TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  variant TEXT NOT NULL,
  PRIMARY KEY (day, ip_hash)
);

CREATE TABLE IF NOT EXISTS events (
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
);

CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts DESC);
