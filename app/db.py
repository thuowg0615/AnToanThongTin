"""Lớp truy cập dữ liệu (SQLite) cho 5 nhóm chức năng:
1. Quản lý tài khoản  2. Xác thực MFA  3. Bảo mật  4. Nhật ký hệ thống  5. Quản lý tài liệu
"""
import hashlib
import sqlite3
import time

from flask import current_app, g, request

# ====================================================================
# Schema
# ====================================================================
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  display_name TEXT,
  role TEXT NOT NULL DEFAULT 'user',          -- 'user' | 'admin'
  is_active INTEGER NOT NULL DEFAULT 1,       -- 0 = admin khóa thủ công
  created_at INTEGER NOT NULL DEFAULT 0,
  totp_secret_enc TEXT,                       -- secret TOTP đã mã hóa AES-GCM
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  last_totp_step INTEGER NOT NULL DEFAULT 0,  -- chống dùng lại mã
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,    -- tự khóa tạm khi sai nhiều lần
  must_change_password INTEGER NOT NULL DEFAULT 0,  -- 1 = đang dùng mật khẩu tạm do admin cấp, phải đổi ngay
  temp_expires INTEGER NOT NULL DEFAULT 0     -- hạn dùng của mật khẩu tạm
);

-- Cài đặt toàn hệ thống (admin bật/tắt xác thực 2 lớp cho TẤT CẢ tài khoản)
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used INTEGER NOT NULL DEFAULT 0
);

-- Nhật ký không có khóa ngoại: log phải còn lại kể cả khi tài khoản bị xóa
CREATE TABLE IF NOT EXISTS login_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  email TEXT,
  ip TEXT,
  user_agent TEXT,
  event TEXT NOT NULL,
  detail TEXT,
  created_at INTEGER NOT NULL
);
-- Bộ đếm sai/khóa cho email CHƯA đăng ký: để thông báo "còn N lần" giống hệt email có thật
-- (không lộ email nào tồn tại trong hệ thống)
CREATE TABLE IF NOT EXISTS login_attempts (
  email TEXT PRIMARY KEY,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_logs_user ON login_logs(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_logs_event ON login_logs(event, created_at);

CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,                  -- sha256(User-Agent)
  user_agent TEXT,
  first_ip TEXT,
  last_ip TEXT,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  UNIQUE(user_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS documents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  content TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_docs_owner ON documents(owner_id);
"""

# Cột thêm sau này: giúp DB cũ (tạo từ bản trước) tự nâng cấp, không cần xóa file
MIGRATIONS = [
    ("users", "display_name", "TEXT"),
    ("users", "role", "TEXT NOT NULL DEFAULT 'user'"),
    ("users", "is_active", "INTEGER NOT NULL DEFAULT 1"),
    ("users", "created_at", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "must_change_password", "INTEGER NOT NULL DEFAULT 0"),
    ("users", "temp_expires", "INTEGER NOT NULL DEFAULT 0"),
    ("login_logs", "user_agent", "TEXT"),
    ("login_logs", "detail", "TEXT"),
]


def now():
    return int(time.time())


# ====================================================================
# Kết nối
# ====================================================================
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        if exc is None:
            db.commit()
        db.close()


def init_db():
    db = get_db()
    db.executescript(SCHEMA)  # tạo bảng mới; bảng cũ giữ nguyên
    for table, column, ddl in MIGRATIONS:
        cols = {r["name"] for r in db.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
    # Email Gmail cũ còn dấu chấm (a.bc@gmail.com) -> dạng chuẩn abc@gmail.com, bỏ qua nếu trùng với tài khoản khác
    from .emailcheck import canonical
    for r in db.execute("SELECT id, email FROM users").fetchall():
        c = canonical(r["email"])
        if c != r["email"] and not db.execute("SELECT 1 FROM users WHERE email=?", (c,)).fetchone():
            db.execute("UPDATE users SET email=? WHERE id=?", (c, r["id"]))


# ====================================================================
# Nhóm 1 + 2: Tài khoản và MFA
# ====================================================================
def get_user(user_id):
    return get_db().execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()


def get_user_by_email(email):
    return get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()


def count_users():
    return get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0]


def list_users():
    return get_db().execute(
        "SELECT id, email, display_name, role, is_active, mfa_enabled,"
        " locked_until, created_at FROM users ORDER BY id"
    ).fetchall()


def mfa_required():
    """Xác thực 2 lớp (mật khẩu + TOTP) đang BẬT cho toàn hệ thống? Mặc định: bật."""
    row = get_db().execute("SELECT value FROM settings WHERE key='mfa_required'").fetchone()
    return row is None or row["value"] == "1"


def set_mfa_required(enabled):
    get_db().execute(
        "INSERT INTO settings(key, value) VALUES('mfa_required', ?)"
        " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        ("1" if enabled else "0",),
    )


def delete_user(user_id):
    """Xóa tài khoản. Mã khôi phục, thiết bị và tài liệu bị xóa theo (ON DELETE CASCADE);
    nhật ký đăng nhập được giữ lại."""
    get_db().execute("DELETE FROM users WHERE id=?", (user_id,))


def update_profile(user_id, display_name):
    get_db().execute("UPDATE users SET display_name=? WHERE id=?",
                     ((display_name or "").strip()[:100] or None, user_id))


def update_password(user_id, password_hash):
    """Đặt mật khẩu mới do chính người dùng chọn: đồng thời hết trạng thái 'mật khẩu tạm'."""
    get_db().execute("UPDATE users SET password_hash=?, must_change_password=0, temp_expires=0 WHERE id=?",
                     (password_hash, user_id))


def set_temp_password(user_id, password_hash, expires):
    """Admin cấp mật khẩu tạm: người dùng phải đổi ngay khi đăng nhập; đồng thời mở khóa tài khoản."""
    get_db().execute(
        "UPDATE users SET password_hash=?, must_change_password=1, temp_expires=?,"
        " failed_attempts=0, locked_until=0 WHERE id=?", (password_hash, expires, user_id))


def reset_mfa(user_id):
    """Admin đặt lại MFA của một tài khoản (mất cả thiết bị lẫn mã khôi phục): xóa secret và toàn bộ mã khôi phục.
    Lần đăng nhập kế tiếp tài khoản phải đăng ký MFA lại từ đầu."""
    db = get_db()
    db.execute("UPDATE users SET totp_secret_enc=NULL, mfa_enabled=0, last_totp_step=0 WHERE id=?", (user_id,))
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))


def set_active(user_id, active):
    """Admin khóa (False) hoặc mở khóa (True) tài khoản. Mở khóa cũng xóa khóa tạm."""
    db = get_db()
    db.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, user_id))
    if active:
        db.execute("UPDATE users SET failed_attempts=0, locked_until=0 WHERE id=?", (user_id,))


def set_role(user_id, role):
    if role not in ("user", "admin"):
        raise ValueError("role không hợp lệ")
    get_db().execute("UPDATE users SET role=? WHERE id=?", (role, user_id))


def disable_mfa(user_id):
    """Tắt MFA: xóa secret và toàn bộ mã khôi phục."""
    db = get_db()
    db.execute("UPDATE users SET mfa_enabled=0, totp_secret_enc=NULL, last_totp_step=0 WHERE id=?",
               (user_id,))
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))


def count_unused_recovery_codes(user_id):
    return get_db().execute(
        "SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used=0", (user_id,)
    ).fetchone()[0]


# ====================================================================
# Nhóm 4: Nhật ký và thiết bị
# ====================================================================
def _ua():
    return (request.headers.get("User-Agent") or "")[:300]


def log_event(user_id, email, event, detail=None):
    get_db().execute(
        "INSERT INTO login_logs(user_id, email, ip, user_agent, event, detail, created_at)"
        " VALUES (?,?,?,?,?,?,?)",
        (user_id, email, request.remote_addr, _ua(), event, detail, now()),
    )


def list_logs(user_id=None, event=None, limit=100, offset=0):
    """Lịch sử hoạt động. user_id=None thì lấy toàn hệ thống (dành cho admin)."""
    sql, params = "SELECT * FROM login_logs WHERE 1=1", []
    if user_id is not None:
        sql += " AND user_id=?"
        params.append(user_id)
    if event:
        sql += " AND event=?"
        params.append(event)
    sql += " ORDER BY id DESC LIMIT ? OFFSET ?"
    params += [max(1, min(int(limit), 500)), max(0, int(offset))]
    return get_db().execute(sql, params).fetchall()


def record_device(user_id):
    """Ghi nhận thiết bị đăng nhập. Trả về True nếu là thiết bị MỚI của người dùng
    đã có thiết bị trước đó (lần đăng nhập đầu tiên không bị tính là lạ)."""
    db = get_db()
    ua, ip, ts = _ua(), request.remote_addr, now()
    fp = hashlib.sha256(ua.encode()).hexdigest()
    known = db.execute("SELECT COUNT(*) FROM devices WHERE user_id=?", (user_id,)).fetchone()[0]
    row = db.execute("SELECT id FROM devices WHERE user_id=? AND fingerprint=?",
                     (user_id, fp)).fetchone()
    if row:
        db.execute("UPDATE devices SET last_seen=?, last_ip=? WHERE id=?", (ts, ip, row["id"]))
        return False
    db.execute(
        "INSERT INTO devices(user_id, fingerprint, user_agent, first_ip, last_ip, first_seen, last_seen)"
        " VALUES (?,?,?,?,?,?,?)",
        (user_id, fp, ua, ip, ip, ts, ts),
    )
    return known > 0


def list_devices(user_id):
    return get_db().execute(
        "SELECT * FROM devices WHERE user_id=? ORDER BY last_seen DESC", (user_id,)
    ).fetchall()


# ====================================================================
# Nhóm 5: Tài liệu. Mọi hàm đều bắt buộc owner_id để chặn truy cập chéo người dùng.
# Chỉ admin mới được truyền any_owner=True (bỏ ràng buộc chủ sở hữu).
# ====================================================================
def create_document(owner_id, title, content=""):
    ts = now()
    cur = get_db().execute(
        "INSERT INTO documents(owner_id, title, content, created_at, updated_at) VALUES (?,?,?,?,?)",
        (owner_id, title.strip()[:200], content, ts, ts),
    )
    return cur.lastrowid


def get_document(doc_id, owner_id, any_owner=False):
    return get_db().execute(
        "SELECT d.*, u.email AS owner_email FROM documents d JOIN users u ON u.id=d.owner_id"
        " WHERE d.id=?" + ("" if any_owner else " AND d.owner_id=?"),
        (doc_id,) if any_owner else (doc_id, owner_id),
    ).fetchone()


def list_documents(owner_id, q=None, any_owner=False):
    sql = ("SELECT d.id, d.title, d.created_at, d.updated_at, d.owner_id, u.email AS owner_email"
           " FROM documents d JOIN users u ON u.id=d.owner_id WHERE 1=1")
    params = []
    if not any_owner:
        sql += " AND d.owner_id=?"
        params.append(owner_id)
    if q:
        like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (d.title LIKE ? ESCAPE '\\' OR d.content LIKE ? ESCAPE '\\')"
        params += [like, like]
    return get_db().execute(sql + " ORDER BY d.updated_at DESC, d.id DESC", params).fetchall()


def update_document(doc_id, owner_id, title, content, any_owner=False):
    """Trả về True nếu cập nhật được (tài liệu tồn tại và thuộc owner)."""
    cur = get_db().execute(
        "UPDATE documents SET title=?, content=?, updated_at=? WHERE id=?"
        + ("" if any_owner else " AND owner_id=?"),
        (title.strip()[:200], content, now(), doc_id) + (() if any_owner else (owner_id,)),
    )
    return cur.rowcount == 1


def delete_document(doc_id, owner_id, any_owner=False):
    cur = get_db().execute(
        "DELETE FROM documents WHERE id=?" + ("" if any_owner else " AND owner_id=?"),
        (doc_id,) if any_owner else (doc_id, owner_id),
    )
    return cur.rowcount == 1