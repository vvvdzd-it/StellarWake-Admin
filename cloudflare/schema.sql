CREATE TABLE IF NOT EXISTS site_content (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  payload TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
INSERT OR IGNORE INTO site_content (id, payload) VALUES (1, '{"heroTitle":"STELLAR WAKE","heroSubtitle":"У каждого мира — своя история, у каждой тайны — своя цена.","books":[],"codex":[],"news":[],"links":{"general":"","print":"","ebook":""},"themeColor":"#e7b65f"}');
