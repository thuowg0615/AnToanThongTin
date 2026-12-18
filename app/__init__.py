"""Cổng sinh viên bảo vệ bằng xác thực đa yếu tố (mật khẩu + TOTP).

Lõi (file này): tài khoản, MFA, phiên, giới hạn thử, nhật ký có chuỗi băm, nhật ký thay đổi dữ liệu.
Nghiệp vụ (portal.py, portal_admin.py): điểm, tài liệu, hồ sơ, quản trị/SOC.
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from functools import wraps
from types import SimpleNamespace

import qrcode
from flask import (Flask, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from . import security as sec
from . import util
from .chain import audit_payload, change_payload, sha, verify_chain, verify_change_chain  # noqa: F401

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  totp_secret_enc BLOB,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  last_totp_step INTEGER,
  role TEXT NOT NULL DEFAULT 'student',
  created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id),
  code_hash TEXT NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS login_attempts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, username TEXT NOT NULL, ip TEXT NOT NULL,
  stage TEXT NOT NULL, success INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_att ON login_attempts(username, ts);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL, event TEXT NOT NULL, username TEXT, ip TEXT,
  detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit_log(username, id);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  title TEXT NOT NULL, body TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  id INTEGER PRIMARY KEY AUTOINCREMENT, sid_hash TEXT UNIQUE NOT NULL,
  user_id INTEGER NOT NULL, created REAL NOT NULL, last_seen REAL NOT NULL,
  ip TEXT, ua TEXT, revoked INTEGER NOT NULL DEFAULT 0, revoked_reason TEXT
);
CREATE TABLE IF NOT EXISTS notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, ts REAL NOT NULL,
  message TEXT NOT NULL, read INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS known_ips(
  user_id INTEGER NOT NULL, ip TEXT NOT NULL, first_seen REAL NOT NULL, PRIMARY KEY(user_id, ip)
);
CREATE TABLE IF NOT EXISTS devices(
  user_id INTEGER NOT NULL, dev_hash TEXT NOT NULL, label TEXT NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, last_ip TEXT,
  PRIMARY KEY(user_id, dev_hash)
);
CREATE TABLE IF NOT EXISTS grades(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  student_id INTEGER NOT NULL REFERENCES users(id),
  course_code TEXT NOT NULL, course_name TEXT NOT NULL, credits INTEGER NOT NULL, term TEXT NOT NULL,
  score_enc BLOB NOT NULL, created_by TEXT, created_at REAL, updated_by TEXT, updated_at REAL
);
CREATE INDEX IF NOT EXISTS ix_grades_student ON grades(student_id);
CREATE TABLE IF NOT EXISTS change_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL,
  actor_id INTEGER, actor_name TEXT NOT NULL, target_user_id INTEGER NOT NULL, target_name TEXT NOT NULL,
  entity TEXT NOT NULL, entity_id TEXT, action TEXT NOT NULL, fields TEXT NOT NULL,
  changes_enc BLOB NOT NULL, ip TEXT, device TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_change_target ON change_log(target_user_id, id);
"""

# Cột thêm sau này (CSDL cũ được nâng cấp tự động)
MIGRATIONS = {
    "users": [("full_name", "TEXT"), ("student_code", "TEXT"), ("email_enc", "BLOB"), ("phone_enc", "BLOB"),
              ("address_enc", "BLOB"), ("locked", "INTEGER NOT NULL DEFAULT 0"), ("locked_reason", "TEXT"),
              ("locked_at", "REAL"), ("mfa_optout", "INTEGER NOT NULL DEFAULT 0"), ("last_login", "REAL")],
    "documents": [("body_enc", "BLOB"), ("visibility", "TEXT NOT NULL DEFAULT 'private'"),
                  ("category", "TEXT"), ("updated_at", "REAL"), ("updated_by", "TEXT")],
}
ROLES = ("student", "lecturer", "admin")


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        DATABASE=os.environ.get("DATABASE", "portal.db"),
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        MFA_MASTER_KEY=os.environ.get("MFA_MASTER_KEY"),
        RECOVERY_PEPPER=os.environ.get("RECOVERY_PEPPER"),
        AUDIT_FILE=os.environ.get("AUDIT_FILE", "audit.log"),
        ISSUER="Cong Sinh Vien",
        MAX_FAILS=5, FAIL_WINDOW=15 * 60, LOCK_SECONDS=15 * 60, IP_MAX_FAILS=20,
        PENDING_TTL=5 * 60,
        IDLE_TIMEOUT={"student": 30 * 60, "lecturer": 20 * 60, "admin": 10 * 60},
        ABS_TIMEOUT=8 * 3600, STEPUP_TTL=5 * 60,
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
        TESTING=False,
    )
    if config:
        app.config.update(config)
    if not app.config["MFA_MASTER_KEY"] or not app.config["RECOVERY_PEPPER"]:
        raise RuntimeError("Thiếu MFA_MASTER_KEY / RECOVERY_PEPPER (xem README)")
    app.master_key = sec.load_key(app.config["MFA_MASTER_KEY"])
    app.pepper = base64.b64decode(app.config["RECOVERY_PEPPER"])
    app.clock = time.time
    keys = {p: sec.derive_key(app.master_key, p) for p in ("pii", "grades", "docs", "changelog")}

    # ------------------------------------------------------------- DB
    def db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_):
        d = g.pop("db", None)
        if d:
            d.close()

    def enc(purpose, aad, text):
        return sec.encrypt_field(keys[purpose], aad, text) if text not in (None, "") else None

    def dec(purpose, aad, blob):
        if not blob:
            return ""
        try:
            return sec.decrypt_field(keys[purpose], aad, blob)
        except ValueError:
            return "[không giải mã được]"

    with app.app_context():
        d = db()
        d.executescript(SCHEMA)
        for table, cols in MIGRATIONS.items():
            have = [r[1] for r in d.execute(f"PRAGMA table_info({table})")]
            for name, decl in cols:
                if name not in have:
                    d.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
        d.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_student_code ON users(student_code)")
        for r in d.execute("SELECT id, owner_id, body FROM documents WHERE body_enc IS NULL AND body<>''").fetchall():
            d.execute("UPDATE documents SET body_enc=?, body='' WHERE id=?",
                      (enc("docs", f"doc:{r['owner_id']}", r["body"]), r["id"]))   # mã hóa dữ liệu cũ
        d.commit()

    # -------------------------------------------------- nhật ký (audit)
    def audit(event, username=None, detail=""):
        """Ghi log có chuỗi băm. Tự gắn nhãn thiết bị của yêu cầu hiện tại."""
        d = db()
        row = d.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        ts = datetime.fromtimestamp(app.clock(), timezone.utc).isoformat(timespec="seconds")
        ip = request.remote_addr or "-"
        dev = util.device_label(request.headers.get("User-Agent"))
        detail = f"{detail} | dev={dev}" if detail else f"dev={dev}"
        h = sha(audit_payload(ts, event, username, ip, detail, prev))
        d.execute("INSERT INTO audit_log(ts,event,username,ip,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
                  (ts, event, username, ip, detail, prev, h))
        d.commit()
        with open(app.config["AUDIT_FILE"], "a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": ts, "event": event, "user": username, "ip": ip,
                                "detail": detail}, ensure_ascii=False) + "\n")

    app.audit_verify = lambda: verify_chain(db())

    def log_change(target, entity, entity_id, action, changes, actor=None, event=None):
        """Nhật ký thay đổi dữ liệu: ai, lúc nào, từ đâu, đổi trường nào, giá trị cũ -> mới.
        Giá trị được mã hóa AES-GCM (khóa 'changelog'); các dòng nối nhau bằng chuỗi băm."""
        actor = actor or g.cu
        d, now = db(), float(app.clock())
        blob = enc("changelog", f"chg:{target['id']}",
                   json.dumps({k: {"old": o, "new": n} for k, (o, n) in changes.items()}, ensure_ascii=False))
        row = d.execute("SELECT hash FROM change_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "0" * 64
        ip = request.remote_addr or "-"
        dev = util.device_label(request.headers.get("User-Agent"))
        fields = ",".join(changes)
        h = sha(change_payload(now, actor["username"], target["username"], entity, entity_id, action,
                               fields, blob, ip, dev, prev))
        d.execute("""INSERT INTO change_log(ts,actor_id,actor_name,target_user_id,target_name,entity,entity_id,
                     action,fields,changes_enc,ip,device,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (now, actor["id"], actor["username"], target["id"], target["username"], entity,
                   str(entity_id), action, fields, blob, ip, dev, prev, h))
        d.commit()
        if event:
            audit(event, actor["username"], f"target={target['username']} {entity}#{entity_id} fields={fields}")

    def read_changes(row):
        try:
            return json.loads(dec("changelog", f"chg:{row['target_user_id']}", row["changes_enc"]) or "{}")
        except ValueError:
            return {}

    # ------------------------------------------------- giới hạn số lần thử
    def record_attempt(username, stage, ok):
        db().execute("INSERT INTO login_attempts(ts,username,ip,stage,success) VALUES(?,?,?,?,?)",
                     (app.clock(), username.lower(), request.remote_addr or "-", stage, int(ok)))
        db().commit()

    def lock_remaining(username):
        now, win = app.clock(), app.config["FAIL_WINDOW"]
        rows = db().execute(
            "SELECT ts FROM login_attempts WHERE username=? AND success=0 AND ts>? ORDER BY ts",
            (username.lower(), now - win)).fetchall()
        if len(rows) >= app.config["MAX_FAILS"]:
            trigger = rows[app.config["MAX_FAILS"] - 1]["ts"]
            until = max(trigger, rows[-1]["ts"]) + app.config["LOCK_SECONDS"]
            return max(0, int(until - now))
        ip_fails = db().execute(
            "SELECT COUNT(*) c FROM login_attempts WHERE ip=? AND success=0 AND ts>?",
            (request.remote_addr or "-", now - win)).fetchone()["c"]
        return app.config["LOCK_SECONDS"] if ip_fails >= app.config["IP_MAX_FAILS"] else 0

    def clear_failures(username):
        db().execute("DELETE FROM login_attempts WHERE username=? AND success=0", (username.lower(),))
        db().commit()

    # ------------------------------------------------------------ CSRF & header
    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["vn_time"] = util.vn_time

    @app.before_request
    def check_csrf():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
                audit("csrf_rejected", session.get("pending_user") or session.get("user"))
                abort(400, "CSRF token không hợp lệ")

    @app.after_request
    def headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'"
        return resp

    @app.context_processor
    def inject():
        u = g.get("cu")
        unread = 0
        if u:
            unread = db().execute("SELECT COUNT(*) c FROM notifications WHERE user_id=? AND read=0",
                                  (u["id"],)).fetchone()["c"]
        return {"cu": u, "unread": unread}

    MESSAGES = {400: "Yêu cầu không hợp lệ.", 403: "Bạn không có quyền truy cập trang này.",
                404: "Không tìm thấy trang hoặc dữ liệu.", 405: "Phương thức không được hỗ trợ.",
                500: "Lỗi hệ thống. Sự cố đã được ghi nhận."}

    def make_handler(code):
        def handler(e):
            msg = getattr(e, "description", "") if code == 400 else ""
            return render_template("error.html", code=code, message=msg or MESSAGES[code]), code
        return handler

    for _c in MESSAGES:
        app.register_error_handler(_c, make_handler(_c))

    # ------------------------------------------------ helpers phiên/user
    def get_user(username):
        return db().execute("SELECT * FROM users WHERE username=?", (username.lower(),)).fetchone()

    def user_secret(u):
        return sec.decrypt_secret(app.master_key, u["id"], u["totp_secret_enc"])

    def pending():
        uname = session.get("pending_user")
        if not uname or app.clock() - session.get("pending_at", 0) > app.config["PENDING_TTL"]:
            session.pop("pending_user", None)
            return None
        u = get_user(uname)
        return None if (u and u["locked"]) else u

    def notify(u, msg):
        db().execute("INSERT INTO notifications(user_id,ts,message) VALUES(?,?,?)", (u["id"], app.clock(), msg))
        db().commit()

    def revoke_sessions(user_id, reason, except_id=None):
        q, args = "UPDATE sessions SET revoked=1, revoked_reason=? WHERE user_id=? AND revoked=0", [reason, user_id]
        if except_id:
            q += " AND id<>?"
            args.append(except_id)
        db().execute(q, args)
        db().commit()

    def finish_login(u, method):
        ip, now = request.remote_addr or "-", app.clock()
        ua = request.headers.get("User-Agent") or ""
        label, dev_hash = util.device_label(ua), hashlib.sha256(ua.encode()).hexdigest()
        known_ip = db().execute("SELECT COUNT(*) c FROM known_ips WHERE user_id=?", (u["id"],)).fetchone()["c"]
        seen_ip = db().execute("SELECT 1 FROM known_ips WHERE user_id=? AND ip=?", (u["id"], ip)).fetchone()
        known_dev = db().execute("SELECT COUNT(*) c FROM devices WHERE user_id=?", (u["id"],)).fetchone()["c"]
        seen_dev = db().execute("SELECT 1 FROM devices WHERE user_id=? AND dev_hash=?", (u["id"], dev_hash)).fetchone()
        session.clear()
        sid = secrets.token_urlsafe(32)
        db().execute("INSERT INTO sessions(sid_hash,user_id,created,last_seen,ip,ua) VALUES(?,?,?,?,?,?)",
                     (hashlib.sha256(sid.encode()).hexdigest(), u["id"], now, now, ip, ua[:200]))
        if not seen_ip:
            db().execute("INSERT INTO known_ips(user_id,ip,first_seen) VALUES(?,?,?)", (u["id"], ip, now))
        if seen_dev:
            db().execute("UPDATE devices SET last_seen=?, last_ip=? WHERE user_id=? AND dev_hash=?",
                         (now, ip, u["id"], dev_hash))
        else:
            db().execute("INSERT INTO devices(user_id,dev_hash,label,first_seen,last_seen,last_ip) VALUES(?,?,?,?,?,?)",
                         (u["id"], dev_hash, label, now, now, ip))
        db().execute("UPDATE users SET last_login=? WHERE id=?", (now, u["id"]))
        db().commit()
        session["user"], session["sid"] = u["username"], sid
        session["mfa_at"] = now if method in ("totp", "enroll") else 0
        clear_failures(u["username"])
        audit("login_success", u["username"], f"method={method}")
        if known_ip and not seen_ip:
            audit("new_ip_login", u["username"], f"ip={ip}")
            notify(u, f"Đăng nhập từ địa chỉ IP mới: {ip}. Nếu không phải bạn, hãy thu hồi phiên và đổi mật khẩu.")
        if known_dev and not seen_dev:
            audit("new_device_login", u["username"], f"device={label}")
            notify(u, f"Đăng nhập từ thiết bị mới: {label}. Nếu không phải bạn, hãy thu hồi phiên và đổi mật khẩu.")

    def current_user():
        if "cu" in g:
            return g.cu
        g.cu = None
        sid = session.get("sid")
        if not sid:
            return None
        row = db().execute("SELECT * FROM sessions WHERE sid_hash=?",
                           (hashlib.sha256(sid.encode()).hexdigest(),)).fetchone()
        u = db().execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone() if row else None
        if not row or row["revoked"] or not u or u["locked"]:
            session.clear()
            return None
        now = app.clock()
        idle = app.config["IDLE_TIMEOUT"].get(u["role"], 1800)
        if now - row["last_seen"] > idle or now - row["created"] > app.config["ABS_TIMEOUT"]:
            db().execute("UPDATE sessions SET revoked=1, revoked_reason='timeout' WHERE id=?", (row["id"],))
            db().commit()
            audit("session_expired", u["username"], f"idle_limit={idle}s")
            session.clear()
            return None
        db().execute("UPDATE sessions SET last_seen=? WHERE id=?", (now, row["id"]))
        db().commit()
        g.cu, g.sess_id = u, row["id"]
        return u

    def login_required(f):
        @wraps(f)
        def w(*a, **k):
            if not current_user():
                return redirect(url_for("login"))
            return f(*a, **k)
        return w

    def role_required(*roles):
        def deco(f):
            @wraps(f)
            def w(*a, **k):
                u = current_user()
                if not u:
                    return redirect(url_for("login"))
                if u["role"] not in roles:
                    audit("forbidden_access", u["username"], request.path)
                    abort(403)
                return f(*a, **k)
            return w
        return deco

    def admin_required(f):
        @wraps(f)
        def w(*a, **k):
            u = current_user()
            if not u:
                return redirect(url_for("login"))
            if u["role"] != "admin":
                audit("forbidden_admin", u["username"], request.path)
                abort(403)
            if app.clock() - session.get("mfa_at", 0) > app.config["STEPUP_TTL"]:
                return redirect(url_for("stepup", next=request.path))
            return f(*a, **k)
        return w

    def issue_recovery_codes(u):
        db().execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
        codes = sec.new_recovery_codes()
        db().executemany("INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)",
                         [(u["id"], sec.hash_recovery(app.pepper, c)) for c in codes])
        db().commit()
        return codes

    def consume_recovery(u, code):
        h = sec.hash_recovery(app.pepper, code)
        rows = db().execute("SELECT id, code_hash FROM recovery_codes WHERE user_id=? AND used_at IS NULL",
                            (u["id"],)).fetchall()
        for r in rows:
            if hmac.compare_digest(r["code_hash"], h):
                db().execute("UPDATE recovery_codes SET used_at=? WHERE id=?", (app.clock(), r["id"]))
                db().commit()
                return True
        return False

    def qr_data_uri(uri):
        buf = io.BytesIO()
        qrcode.make(uri).save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    GENERIC = "Thông tin đăng nhập không đúng hoặc tài khoản đang bị tạm khóa."

    # ---------------------------------------------------------- routes: tài khoản
    @app.get("/")
    def index():
        return redirect(url_for("home") if session.get("user") else url_for("login"))

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            f = request.form
            username = f.get("username", "").strip().lower()
            pw = f.get("password", "")
            full_name = " ".join(f.get("full_name", "").split())
            code = f.get("student_code", "").strip().upper()
            email = f.get("email", "").strip()
            errs = sec.validate_password(pw, username)
            if not username.isalnum() or not username.isascii() or not 3 <= len(username) <= 32:
                errs.append("Tên đăng nhập 3–32 ký tự chữ/số, không dấu.")
            if not 2 <= len(full_name) <= 80:
                errs.append("Họ tên 2–80 ký tự.")
            if not re.fullmatch(r"[A-Z0-9]{4,20}", code):
                errs.append("Mã sinh viên 4–20 ký tự chữ/số.")
            if not util.EMAIL_RE.match(email) or len(email) > 120:
                errs.append("Email không hợp lệ.")
            if not errs and (get_user(username) or db().execute(
                    "SELECT 1 FROM users WHERE student_code=?", (code,)).fetchone()):
                errs.append("Không thể tạo tài khoản với thông tin này.")
            if errs:
                for e in errs:
                    flash(e)
                return render_template("register.html"), 400
            cur = db().execute("INSERT INTO users(username,password_hash,created_at,full_name,student_code) VALUES(?,?,?,?,?)",
                               (username, sec.hash_password(pw), app.clock(), full_name, code))
            db().execute("UPDATE users SET email_enc=? WHERE id=?",
                         (enc("pii", f"pii:{cur.lastrowid}:email", email), cur.lastrowid))
            db().commit()
            audit("register", username)
            flash("Đăng ký thành công. Hãy đăng nhập để thiết lập MFA.")
            return redirect(url_for("login"))
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            pw = request.form.get("password", "")
            if lock_remaining(username):
                audit("login_blocked", username, "locked_out")
                flash(GENERIC)
                return render_template("login.html"), 429
            u = get_user(username)
            ok = sec.verify_password(u["password_hash"] if u else sec.DUMMY_HASH, pw) and u is not None
            record_attempt(username, "password", ok)
            if not ok:
                audit("login_password_fail", username)
                flash(GENERIC)
                return render_template("login.html"), 401
            if u["locked"]:
                audit("login_blocked_locked", username, u["locked_reason"] or "")
                flash("Tài khoản đã bị quản trị viên khóa. Lý do: " + (u["locked_reason"] or "không nêu") +
                      ". Vui lòng liên hệ quản trị viên.")
                return render_template("login.html"), 403
            audit("login_password_ok", username)
            if u["mfa_enabled"]:
                session.clear()
                session["pending_user"], session["pending_at"] = u["username"], app.clock()
                return redirect(url_for("mfa_verify"))
            if u["mfa_optout"]:          # sinh viên đã chủ động tắt MFA: vào bằng mật khẩu, nhưng bị ghi nhận
                finish_login(u, "password_only")
                audit("login_without_mfa", u["username"])
                notify(u, "MFA của bạn đang TẮT. Hãy bật lại ở mục Bảo mật để bảo vệ điểm và hồ sơ.")
                return redirect(url_for("home"))
            session.clear()
            session["pending_user"], session["pending_at"] = u["username"], app.clock()
            return redirect(url_for("mfa_setup"))
        return render_template("login.html")

    @app.route("/login/mfa", methods=["GET", "POST"])
    def mfa_verify():
        u = pending()
        if not u:
            return redirect(url_for("login"))
        if not u["mfa_enabled"]:
            return redirect(url_for("mfa_setup"))
        if request.method == "POST":
            if lock_remaining(u["username"]):
                audit("mfa_blocked", u["username"], "locked_out")
                flash(GENERIC)
                return render_template("mfa_verify.html"), 429
            mode = request.form.get("mode", "totp")
            code = request.form.get("code", "")
            if mode == "recovery":
                ok = consume_recovery(u, code)
                record_attempt(u["username"], "recovery", ok)
                if ok:
                    left = db().execute("SELECT COUNT(*) c FROM recovery_codes WHERE user_id=? AND used_at IS NULL",
                                        (u["id"],)).fetchone()["c"]
                    audit("recovery_code_used", u["username"], f"remaining={left}")
                    finish_login(u, "recovery")
                    notify(u, f"Mã khôi phục vừa được dùng để đăng nhập (còn {left} mã). "
                              "Nếu không phải bạn, hãy đặt lại MFA và đổi mật khẩu.")
                    return redirect(url_for("home"))
                audit("mfa_fail", u["username"], "recovery_invalid_or_used")
            else:
                step = sec.verify_totp(user_secret(u), code, app.clock(), u["last_totp_step"])
                record_attempt(u["username"], "totp", step is not None)
                if step is not None:
                    db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, u["id"]))
                    db().commit()
                    finish_login(u, "totp")
                    return redirect(url_for("home"))
                audit("mfa_fail", u["username"], "totp_invalid_expired_or_reused")
            flash("Mã xác thực không đúng hoặc đã hết hạn.")
            return render_template("mfa_verify.html"), 401
        return render_template("mfa_verify.html")

    @app.route("/mfa/setup", methods=["GET", "POST"])
    def mfa_setup():
        """Đăng ký MFA: khi mới đăng nhập (bắt buộc) hoặc khi bật lại từ trang Bảo mật."""
        u = pending()
        via_session = False
        if not u:
            u = current_user()
            via_session = bool(u)
        if not u:
            return redirect(url_for("login"))
        if u["mfa_enabled"]:
            return redirect(url_for("security") if via_session else url_for("mfa_verify"))
        if not u["totp_secret_enc"]:
            s = sec.new_totp_secret()
            db().execute("UPDATE users SET totp_secret_enc=? WHERE id=?",
                         (sec.encrypt_secret(app.master_key, u["id"], s), u["id"]))
            db().commit()
            u = get_user(u["username"])
        if request.method == "POST":
            if lock_remaining(u["username"]):
                flash(GENERIC)
                return render_template("login.html"), 429
            step = sec.verify_totp(user_secret(u), request.form.get("code", ""), app.clock(), None)
            record_attempt(u["username"], "enroll", step is not None)
            if step is None:
                audit("mfa_enroll_fail", u["username"])
                flash("Mã không đúng. Kiểm tra đồng hồ điện thoại rồi thử lại.")
            else:
                db().execute("UPDATE users SET mfa_enabled=1, mfa_optout=0, last_totp_step=? WHERE id=?",
                             (step, u["id"]))
                db().commit()
                codes = issue_recovery_codes(u)
                audit("mfa_enrolled", u["username"])
                if via_session:
                    session["mfa_at"] = app.clock()
                    log_change(u, "security", u["id"], "enabled", {"mfa": ("tắt", "bật")}, actor=u)
                else:
                    finish_login(u, "enroll")
                return render_template("recovery_codes.html", codes=codes)
        secret = user_secret(u)
        uri = sec.provisioning_uri(secret, u["username"], app.config["ISSUER"])
        return render_template("mfa_setup.html", qr=qr_data_uri(uri), secret=secret)

    @app.route("/mfa/reset", methods=["GET", "POST"])
    def mfa_reset():
        """Mất thiết bị: MẬT KHẨU + MÃ KHÔI PHỤC. Quản trị không tự reset (cần quản trị viên khác)."""
        if request.method == "POST":
            username = request.form.get("username", "").strip().lower()
            if lock_remaining(username):
                audit("reset_blocked", username, "locked_out")
                flash(GENERIC)
                return render_template("mfa_reset.html"), 429
            u = get_user(username)
            if u and u["role"] == "admin":
                record_attempt(username, "reset", False)
                audit("admin_self_reset_denied", username)
                flash(GENERIC)
                return render_template("mfa_reset.html"), 401
            pw_ok = sec.verify_password(u["password_hash"] if u else sec.DUMMY_HASH,
                                        request.form.get("password", "")) and u is not None
            rec_ok = bool(u and u["mfa_enabled"] and not u["locked"]) and pw_ok and \
                consume_recovery(u, request.form.get("code", ""))
            record_attempt(username, "reset", rec_ok)
            if not rec_ok:
                audit("mfa_reset_fail", username)
                flash(GENERIC)
                return render_template("mfa_reset.html"), 401
            db().execute("UPDATE users SET mfa_enabled=0, totp_secret_enc=NULL, last_totp_step=NULL WHERE id=?",
                         (u["id"],))
            db().execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
            db().commit()
            audit("mfa_reset", username, "secret+recovery_codes revoked; re-enrollment required")
            log_change(u, "security", u["id"], "reset", {"mfa": ("bật", "đặt lại, chờ đăng ký thiết bị mới")}, actor=u)
            revoke_sessions(u["id"], "mfa_reset")
            notify(u, "MFA của bạn vừa được đặt lại bằng mã khôi phục. Nếu không phải bạn, hãy đổi mật khẩu ngay.")
            flash("Đã đặt lại MFA. Đăng nhập để đăng ký thiết bị mới.")
            return redirect(url_for("login"))
        return render_template("mfa_reset.html")

    @app.route("/account/recovery", methods=["GET", "POST"])
    @login_required
    def regenerate_recovery():
        u = g.cu
        if not u["mfa_enabled"]:
            return redirect(url_for("security"))
        if request.method == "POST":
            step = sec.verify_totp(user_secret(u), request.form.get("code", ""), app.clock(), u["last_totp_step"])
            record_attempt(u["username"], "regen", step is not None)
            if step is None:
                audit("recovery_regen_fail", u["username"])
                flash("Mã TOTP không đúng.")
                return render_template("regen.html"), 401
            db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, u["id"]))
            codes = issue_recovery_codes(u)
            audit("recovery_regenerated", u["username"])
            log_change(u, "security", u["id"], "recovery_regenerated", {"mã khôi phục": ("bộ cũ", "bộ mới")})
            notify(u, "Bộ mã khôi phục mới vừa được tạo; bộ cũ đã vô hiệu.")
            return render_template("recovery_codes.html", codes=codes)
        return render_template("regen.html")

    @app.route("/account/sessions", methods=["GET", "POST"])
    @login_required
    def sessions_page():
        u = g.cu
        if request.method == "POST":
            if request.form.get("which") == "others":
                revoke_sessions(u["id"], "user_revoke_others", except_id=g.sess_id)
                audit("session_revoked", u["username"], "all_other_sessions")
            else:
                try:
                    sid_id = int(request.form.get("id", ""))
                except ValueError:
                    abort(400)
                if sid_id != g.sess_id:
                    db().execute("UPDATE sessions SET revoked=1, revoked_reason='user_revoke' WHERE id=? AND user_id=?",
                                 (sid_id, u["id"]))
                    db().commit()
                    audit("session_revoked", u["username"], f"id={sid_id}")
            return redirect(url_for("sessions_page"))
        rows = db().execute("SELECT * FROM sessions WHERE user_id=? AND revoked=0 ORDER BY last_seen DESC",
                            (u["id"],)).fetchall()
        return render_template("sessions.html", rows=rows, current=g.sess_id, now=app.clock())

    @app.route("/stepup", methods=["GET", "POST"])
    @login_required
    def stepup():
        u = g.cu
        nxt = request.args.get("next", "/admin/soc")
        if not nxt.startswith("/") or nxt.startswith("//"):
            nxt = "/admin/soc"
        if not u["mfa_enabled"]:
            abort(403)
        if request.method == "POST":
            if lock_remaining(u["username"]):
                flash(GENERIC)
                return render_template("stepup.html", next=nxt), 429
            step = sec.verify_totp(user_secret(u), request.form.get("code", ""), app.clock(), u["last_totp_step"])
            record_attempt(u["username"], "stepup", step is not None)
            if step is None:
                audit("stepup_fail", u["username"])
                flash("Mã không đúng hoặc đã dùng.")
                return render_template("stepup.html", next=nxt), 401
            db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, u["id"]))
            db().commit()
            session["mfa_at"] = app.clock()
            audit("stepup_ok", u["username"])
            return redirect(nxt)
        return render_template("stepup.html", next=nxt)

    @app.post("/logout")
    def logout():
        audit("logout", session.get("user"))
        if session.get("sid"):
            db().execute("UPDATE sessions SET revoked=1, revoked_reason='logout' WHERE sid_hash=?",
                         (hashlib.sha256(session["sid"].encode()).hexdigest(),))
            db().commit()
        session.clear()
        return redirect(url_for("login"))

    # ----------------------------------------------- ngữ cảnh dùng chung cho nghiệp vụ
    ctx = SimpleNamespace(
        db=db, audit=audit, log_change=log_change, read_changes=read_changes, notify=notify, enc=enc, dec=dec,
        revoke_sessions=revoke_sessions, login_required=login_required, role_required=role_required,
        admin_required=admin_required, current_user=current_user, get_user=get_user, user_secret=user_secret,
        lock_remaining=lock_remaining, record_attempt=record_attempt, clear_failures=clear_failures,
        GENERIC=GENERIC, ROLES=ROLES)
    from . import portal, portal_admin
    portal.register(app, ctx)
    portal_admin.register(app, ctx)
    return app
