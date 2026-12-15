-- Thanh Vân Tiên Cảnh — Cloudflare D1 schema
-- Chạy: npx wrangler d1 execute thanhvan-db --remote --file=schema.sql
-- (worker.js cũng tự tạo bảng nếu chưa có, file này để khởi tạo rõ ràng)

CREATE TABLE IF NOT EXISTS users (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  username   TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pass_hash  TEXT NOT NULL,   -- PBKDF2-SHA256, base64 (không lưu mật khẩu gốc)
  salt       TEXT NOT NULL,   -- base64
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS saves (
  user_id    INTEGER PRIMARY KEY REFERENCES users(id),
  data       TEXT NOT NULL,   -- JSON tiến trình game
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,  -- SHA-256 của token đăng nhập, base64
  user_id    INTEGER NOT NULL REFERENCES users(id),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
