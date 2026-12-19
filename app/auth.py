import base64
import io
import secrets
import sqlite3
import time
from functools import wraps

import pyotp
import qrcode
import qrcode.image.svg
from flask import (Blueprint, abort, current_app, flash, redirect, render_template,
                   request, session, url_for)

from .db import (count_users, get_db, get_user, get_user_by_email, log_event,
                 mfa_required, record_device, update_password)
from .extensions import limiter
from .security import (DUMMY_HASH, decrypt_secret, encrypt_secret, hash_password,
                       hash_recovery, verify_password, verify_totp)

bp = Blueprint("auth", __name__)

MAX_FAILS = 5
LOCK_SECONDS = 15 * 60
PENDING_TTL = 300  # 5 phút để nhập mã sau khi qua bước mật khẩu


def now():
    return int(time.time())


def enc_key():
    return bytes.fromhex(current_app.config["MFA_ENC_KEY"])


def needs_totp(user):
    """Xác thực 2 lớp đang bật toàn hệ thống VÀ tài khoản đã đăng ký TOTP thì mới đòi mã TOTP."""
    return mfa_required() and bool(user["mfa_enabled"])


def must_enroll(user):
    """Phải đăng ký/đặt lại TOTP trước khi dùng tiếp: đang bị buộc đặt lại (sau khi dùng mã khôi phục),
    hoặc 2 lớp đang bật mà tài khoản chưa có TOTP."""
    return bool(session.get("must_reset_mfa")) or (mfa_required() and not user["mfa_enabled"])


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if "uid" not in session:
            return redirect(url_for("auth.login"))
        # Kiểm tra lại mỗi request: tài khoản bị chặn/xóa bị đăng xuất ngay
        user = get_user(session["uid"])
        if user is None or not user["is_active"]:
            session.clear()
            flash("Tài khoản không còn khả dụng.")
            return redirect(url_for("auth.login"))
        if user["must_change_password"]:
            # Đang dùng mật khẩu tạm: chỉ được vào trang đổi mật khẩu (hoặc đăng xuất), đổi xong mới tới bước đăng ký MFA.
            # Trả về view ngay để không rơi vào kiểm tra must_enroll bên dưới (nếu không sẽ lặp chuyển hướng).
            if request.endpoint in ("account.force_change", "auth.logout"):
                return view(*a, **kw)
            return redirect(url_for("account.force_change"))
        if must_enroll(user) and request.endpoint not in ("auth.mfa_setup", "auth.logout"):
            return redirect(url_for("auth.mfa_setup"))
        return view(*a, **kw)
    return wrapped


def admin_required(view):
    """Chỉ role 'admin'. Role luôn đọc từ DB (không tin session) nên đổi role có hiệu lực ngay."""
    @login_required
    @wraps(view)
    def wrapped(*a, **kw):
        user = get_user(session["uid"])
        if user["role"] != "admin":
            log_event(user["id"], user["email"], "ADMIN_DENIED", request.path)
            abort(403)
        return view(*a, **kw)
    return wrapped


def register_fail(user, event):
    """Ghi log, tăng bộ đếm sai; khóa tạm khi sai >= MAX_FAILS. Trả về True nếu vừa bị khóa."""
    db = get_db()
    fails = user["failed_attempts"] + 1
    log_event(user["id"], user["email"], event)
    if fails >= MAX_FAILS:
        db.execute("UPDATE users SET failed_attempts=0, locked_until=? WHERE id=?",
                   (now() + LOCK_SECONDS, user["id"]))
        log_event(user["id"], user["email"], "LOCKED")
        return True
    db.execute("UPDATE users SET failed_attempts=? WHERE id=?", (fails, user["id"]))
    return False


def lock_minutes():
    return LOCK_SECONDS // 60


def locked_notice(locked_until):
    """Thông báo khi đang bị khóa, kèm số phút còn lại."""
    left = max(1, -(-(locked_until - now()) // 60))   # làm tròn lên
    return f"Tài khoản đang bị khóa do nhập sai nhiều lần. Vui lòng thử lại sau {left} phút."


def fail_notice(user_id, locked, what="Email hoặc mật khẩu không đúng."):
    """Thông báo sau một lần nhập sai: còn bao nhiêu lần, hoặc vừa bị khóa 15 phút.
    Đọc lại bộ đếm từ DB (register_fail đã cập nhật)."""
    if locked:
        return f"Bạn đã nhập sai {MAX_FAILS} lần liên tiếp. Tài khoản bị khóa {lock_minutes()} phút."
    row = get_user(user_id)
    left = MAX_FAILS - row["failed_attempts"]
    return f"{what} Bạn còn {left} lần thử trước khi tài khoản bị khóa {lock_minutes()} phút."


def unknown_email_notice(email, what="Email hoặc mật khẩu không đúng."):
    """Email chưa đăng ký: đếm và khóa y như tài khoản thật để thông báo không tiết lộ email có tồn tại."""
    db = get_db()
    email = email[:254]
    rec = db.execute("SELECT failed_attempts, locked_until FROM login_attempts WHERE email=?", (email,)).fetchone()
    t = now()
    if rec and rec["locked_until"] > t:
        return locked_notice(rec["locked_until"])
    fails = (rec["failed_attempts"] if rec else 0) + 1
    if fails >= MAX_FAILS:
        new_fails, new_lock = 0, t + LOCK_SECONDS
    else:
        new_fails, new_lock = fails, 0
    db.execute(
        "INSERT INTO login_attempts(email, failed_attempts, locked_until) VALUES (?,?,?)"
        " ON CONFLICT(email) DO UPDATE SET failed_attempts=excluded.failed_attempts,"
        " locked_until=excluded.locked_until", (email, new_fails, new_lock))
    if fails >= MAX_FAILS:
        return f"Bạn đã nhập sai {MAX_FAILS} lần liên tiếp. Tài khoản bị khóa {lock_minutes()} phút."
    return (f"{what} Bạn còn {MAX_FAILS - fails} lần thử "
            f"trước khi tài khoản bị khóa {lock_minutes()} phút.")


def contact_email():
    """Email liên hệ admin hiển thị ở trang Quên mật khẩu: ADMIN_CONTACT_EMAIL trong .env,
    nếu để trống thì dùng email của admin đang hoạt động đầu tiên."""
    configured = current_app.config.get("ADMIN_CONTACT_EMAIL")
    if configured:
        return configured
    row = get_db().execute(
        "SELECT email FROM users WHERE role='admin' AND is_active=1 ORDER BY id LIMIT 1").fetchone()
    return row["email"] if row else None


def finish_login(user):
    """Cấp session đầy đủ. session.clear() chống session fixation."""
    session.clear()
    session["uid"] = user["id"]
    get_db().execute("UPDATE users SET failed_attempts=0 WHERE id=?", (user["id"],))
    log_event(user["id"], user["email"], "LOGIN_OK")
    if user["must_change_password"]:
        log_event(user["id"], user["email"], "TEMP_PASSWORD_LOGIN")
    if record_device(user["id"]):
        log_event(user["id"], user["email"], "NEW_DEVICE")


def confirm_identity(user):
    """Xác thực lại trước thao tác nhạy cảm (step-up).
    Đang dùng 2 bước: bắt buộc mã TOTP mới (chống dùng lại). Ngược lại: nhập lại mật khẩu.
    Trả về (ok, locked). Sai sẽ được tính vào bộ đếm khóa tài khoản."""
    db = get_db()
    if needs_totp(user):
        secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
        step = verify_totp(secret, request.form.get("token", ""), user["last_totp_step"], time.time())
        if step is not None:
            db.execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
            return True, False
    elif verify_password(user["password_hash"], request.form.get("password", "")):
        return True, False
    return False, register_fail(user, "STEPUP_FAIL")


def pending_user():
    uid = session.get("pending_uid")
    if not uid or now() - session.get("pending_at", 0) > PENDING_TTL:
        session.clear()
        return None
    user = get_user(uid)
    if user is None or not user["is_active"] or user["locked_until"] > now():
        session.clear()
        return None
    return user


# ---------------- Đăng ký / đăng nhập ----------------
@bp.route("/")
def index():
    return redirect(url_for("auth.dashboard"))


@bp.route("/register", methods=["GET", "POST"])
@limiter.limit("10 per hour", methods=["POST"])
def register():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if "@" not in email or len(email) > 254:
            flash("Email không hợp lệ.")
        elif len(password) < 10:
            flash("Mật khẩu tối thiểu 10 ký tự.")
        else:
            # Tài khoản đầu tiên của hệ thống là admin; các tài khoản sau là user thường
            role = "admin" if count_users() == 0 else "user"
            try:
                get_db().execute("INSERT INTO users(email, password_hash, role, created_at) VALUES (?,?,?,?)",
                                 (email, hash_password(password), role, now()))
            except sqlite3.IntegrityError:
                flash("Email đã được đăng ký.")
            else:
                flash("Đăng ký thành công, hãy đăng nhập.")
                return redirect(url_for("auth.login"))
    return render_template("register.html")


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit("20 per 15 minutes", methods=["POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        user = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

        if user is None:
            verify_password(DUMMY_HASH, password)
            log_event(None, email, "UNKNOWN_USER")
            flash(unknown_email_notice(email))
        elif not user["is_active"]:
            log_event(user["id"], email, "DISABLED_ATTEMPT")
            flash("Tài khoản đã bị chặn bởi quản trị viên. Vui lòng liên hệ quản trị viên.")
        elif user["locked_until"] > now():
            log_event(user["id"], email, "LOCKED_ATTEMPT")
            flash(locked_notice(user["locked_until"]))
        elif not verify_password(user["password_hash"], password):
            locked = register_fail(user, "PASSWORD_FAIL")
            flash(fail_notice(user["id"], locked))
        elif user["must_change_password"] and user["temp_expires"] < now():
            log_event(user["id"], email, "TEMP_PASSWORD_EXPIRED")
            flash("Mật khẩu tạm đã hết hạn. Vui lòng liên hệ quản trị viên để được cấp lại.")
        else:
            log_event(user["id"], email, "PASSWORD_OK")
            if needs_totp(user):
                session.clear()
                session["pending_uid"] = user["id"]  # CHƯA phải đã đăng nhập
                session["pending_at"] = now()
                return redirect(url_for("auth.login_mfa"))
            finish_login(user)
            if mfa_required():
                # Hệ thống bật 2 lớp nhưng tài khoản chưa đăng ký TOTP: bắt buộc đăng ký trước
                session["must_reset_mfa"] = True
                flash("Hệ thống yêu cầu xác thực 2 lớp. Hãy thiết lập trước khi tiếp tục.")
                return redirect(url_for("auth.mfa_setup"))
            return redirect(url_for("auth.dashboard"))
    return render_template("login.html")


@bp.route("/login/mfa", methods=["GET", "POST"])
@limiter.limit("10 per 15 minutes", methods=["POST"])
def login_mfa():
    user = pending_user()
    if user is None:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
        step = verify_totp(secret, request.form.get("token", ""), user["last_totp_step"], time.time())
        if step is None:
            locked = register_fail(user, "TOTP_FAIL")
            if locked:
                session.clear()
                flash(fail_notice(user["id"], True))
                return redirect(url_for("auth.login"))
            flash(fail_notice(user["id"], False, "Mã xác thực không đúng."))
        else:
            get_db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
            finish_login(user)
            return redirect(url_for("auth.dashboard"))
    return render_template("login_mfa.html")


@bp.route("/login/recovery", methods=["GET", "POST"])
@limiter.limit("10 per 15 minutes", methods=["POST"])
def login_recovery():
    user = pending_user()
    if user is None:
        return redirect(url_for("auth.login"))
    if request.method == "POST":
        db = get_db()
        row = db.execute(
            "SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used=0",
            (user["id"], hash_recovery(request.form.get("code", ""))),
        ).fetchone()
        if row is None:
            locked = register_fail(user, "RECOVERY_FAIL")
            if locked:
                session.clear()
                flash(fail_notice(user["id"], True))
                return redirect(url_for("auth.login"))
            flash(fail_notice(user["id"], False, "Mã khôi phục không đúng hoặc đã dùng."))
        else:
            db.execute("UPDATE recovery_codes SET used=1 WHERE id=?", (row["id"],))
            log_event(user["id"], user["email"], "RECOVERY_USED")
            finish_login(user)
            session["must_reset_mfa"] = True  # bắt buộc đặt lại MFA
            return redirect(url_for("auth.mfa_setup"))
    return render_template("login_recovery.html")


@bp.route("/forgot", methods=["GET", "POST"])
@limiter.limit("10 per 15 minutes", methods=["POST"])
def forgot():
    """Quên mật khẩu: chỉ cần MỘT trong hai: mã OTP hiện tại (6 số) HOẶC một mã khôi phục chưa dùng (10 ký tự).
    Một ô nhập duy nhất; 6 chữ số thì kiểm tra như OTP, ngược lại kiểm tra như mã khôi phục.
    Mọi lỗi dùng chung một thông báo + bộ đếm khóa như đăng nhập (không lộ email có tồn tại hay không)."""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        code = request.form.get("code", "").strip()
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        what = "Email, mã OTP hoặc mã khôi phục không đúng (hoặc tài khoản chưa đăng ký MFA)."
        user = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()

        if len(new) < 10:
            flash("Mật khẩu mới tối thiểu 10 ký tự.")
        elif new != confirm:
            flash("Mật khẩu mới và phần nhập lại không khớp.")
        elif user is None:
            verify_password(DUMMY_HASH, new)
            log_event(None, email, "UNKNOWN_USER", "forgot")
            flash(unknown_email_notice(email, what))
        elif not user["is_active"]:
            log_event(user["id"], email, "DISABLED_ATTEMPT", "forgot")
            flash("Tài khoản đã bị chặn bởi quản trị viên. Vui lòng liên hệ quản trị viên.")
        elif user["locked_until"] > now():
            log_event(user["id"], email, "LOCKED_ATTEMPT", "forgot")
            flash(locked_notice(user["locked_until"]))
        else:
            db = get_db()
            step, row = None, None
            if user["mfa_enabled"] and user["totp_secret_enc"]:
                if code.isdigit() and len(code) == 6:        # nhập mã OTP
                    secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
                    step = verify_totp(secret, code, user["last_totp_step"], time.time())
                else:                                         # nhập mã khôi phục
                    row = db.execute(
                        "SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used=0",
                        (user["id"], hash_recovery(code))).fetchone()
            if step is None and row is None:
                locked = register_fail(user, "RESET_FAIL")
                flash(fail_notice(user["id"], locked, what))
            else:
                db.execute("UPDATE users SET failed_attempts=0 WHERE id=?", (user["id"],))
                if step is not None:                          # OTP đã dùng: không dùng lại được
                    db.execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
                else:                                         # mã khôi phục chỉ dùng một lần
                    db.execute("UPDATE recovery_codes SET used=1 WHERE id=?", (row["id"],))
                update_password(user["id"], hash_password(new))
                log_event(user["id"], email, "PASSWORD_RESET", "bằng OTP" if step is not None else "bằng mã khôi phục")
                left = db.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used=0",
                                  (user["id"],)).fetchone()[0]
                msg = "Đã đặt lại mật khẩu, hãy đăng nhập bằng mật khẩu mới."
                if left <= 2:
                    msg += f" Chỉ còn {left} mã khôi phục, hãy cấp lại bộ mã mới trong mục Thông tin cá nhân."
                flash(msg)
                return redirect(url_for("auth.login"))
    return render_template("forgot.html", contact_email=contact_email())


@bp.route("/logout", methods=["POST"])
def logout():
    user = get_user(session["uid"]) if "uid" in session else None
    if user is not None:
        log_event(user["id"], user["email"], "LOGOUT")   # ghi nhận đăng xuất vào nhật ký
    session.clear()
    return redirect(url_for("auth.login"))


@bp.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=get_user(session["uid"]))


def issue_recovery_codes(user_id):
    """Xóa toàn bộ mã khôi phục cũ (kể cả mã chưa dùng) rồi cấp bộ 8 mã mới.
    Chỉ lưu SHA-256; bản rõ trả về để hiển thị đúng một lần."""
    db = get_db()
    db.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
    codes = [secrets.token_hex(5) for _ in range(8)]
    db.executemany("INSERT INTO recovery_codes(user_id, code_hash) VALUES (?,?)",
                   [(user_id, hash_recovery(c)) for c in codes])
    return codes


# ---------------- Bật / đặt lại MFA ----------------
def qr_data_uri(uri):
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


def render_setup(secret, user):
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="MFA-Demo")
    return render_template("mfa_setup.html", qr=qr_data_uri(uri), secret=secret)


@bp.route("/mfa/setup", methods=["GET", "POST"])
@login_required
@limiter.limit("20 per 15 minutes", methods=["POST"])
def mfa_setup():
    user = get_user(session["uid"])
    if not mfa_required():
        session.pop("must_reset_mfa", None)  # tránh vòng lặp chuyển hướng
        flash("Xác thực 2 lớp đang tắt trên toàn hệ thống.")
        return redirect(url_for("auth.dashboard"))
    if request.method == "GET" or "temp_secret" not in session:
        session["temp_secret"] = session.get("temp_secret") or pyotp.random_base32()
        return render_setup(session["temp_secret"], user)

    secret = session["temp_secret"]
    step = verify_totp(secret, request.form.get("token", ""), 0, time.time())
    if step is None:
        flash("Mã không đúng, thử lại.")
        return render_setup(secret, user)

    db = get_db()
    db.execute(
        "UPDATE users SET totp_secret_enc=?, mfa_enabled=1, last_totp_step=? WHERE id=?",
        (encrypt_secret(enc_key(), secret), step, user["id"]),
    )
    codes = issue_recovery_codes(user["id"])
    log_event(user["id"], user["email"], "MFA_ENABLED")
    session.pop("temp_secret", None)
    session.pop("must_reset_mfa", None)
    return render_template("recovery_codes.html", codes=codes)  # chỉ hiện 1 lần