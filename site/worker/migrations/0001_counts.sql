-- Daily totals only: no IPs, user agents, cookies or anything that identifies a visitor.
CREATE TABLE IF NOT EXISTS counts (
  day   TEXT NOT NULL,     -- UTC date, YYYY-MM-DD
  event TEXT NOT NULL,     -- view, buy_click, checkout_created, download, sale, ref:<host>
  n     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, event)
);
