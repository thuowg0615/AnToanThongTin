"""Kiểm thử: quên mật khẩu (OTP + mã khôi phục), cấp lại mã khôi phục, admin thêm người dùng, admin đặt lại MFA."""
import re
import time

import pyotp

from app.db import get_db

PW, NEW = "CorrectHorse#42", "BrandNewPass#77"
ADMIN, USER = "admin@example.com", "user@example.com"


def code_at(secret, offset=0):
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30) + offset)


def q(app, sql, *p):
    with app.app_context():
        return get_db().execute(sql, p).fetchall()


def run(app, sql, *p):
    with app.app_context():
        db = get_db()
        db.execute(sql, p)
        db.commit()


def set_mfa(app, on):
    run(app, "INSERT INTO settings(key,value) VALUES('mfa_required',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        "1" if on else "0")


def fresh(app, email):
    """Cho phép dùng lại mã TOTP của bước hiện tại (các test dùng nhiều mã trong cùng 30 giây)."""
    run(app, "UPDATE users SET last_totp_step=0 WHERE email=?", email)


def login(c, email, pw=PW):
    return c.post("/login", data={"email": email, "password": pw})


def enroll(app, email):
    """Đăng ký tài khoản (nếu chưa có), bật MFA. Trả về (secret, codes). Khi xong client đã đăng nhập."""
    c = app.test_client()
    c.post("/register", data={"email": email, "password": PW})
    set_mfa(app, True)
    login(c, email)
    c.get("/mfa/setup")
    with c.session_transaction() as s:
        secret = s["temp_secret"]
    r = c.post("/mfa/setup", data={"token": code_at(secret)})
    codes = re.findall(r'<code class="rc">([0-9a-f]{10})</code>', r.get_data(as_text=True))
    assert len(codes) == 8
    return c, secret, codes


def forgot(app, email, code, new=NEW, confirm=None):
    """Một ô nhập duy nhất: mã OTP (6 số) hoặc mã khôi phục."""
    c = app.test_client()
    r = c.post("/forgot", data={"email": email, "code": code,
                                "new_password": new, "confirm_password": confirm or new}, follow_redirects=True)
    return r.get_data(as_text=True)


def can_login(app, email, pw):
    c = app.test_client()
    r = login(c, email, pw)
    return r.status_code == 302 and "/login/mfa" in r.headers["Location"] or c.get("/dashboard").status_code == 200


# ---------- Quên mật khẩu: chỉ cần OTP HOẶC mã khôi phục ----------
def test_forgot_password_with_otp_only(app):
    _, secret, codes = enroll(app, USER)
    fresh(app, USER)
    assert "Đã đặt lại mật khẩu" in forgot(app, USER, code_at(secret))
    assert not can_login(app, USER, PW) and can_login(app, USER, NEW)
    assert "PASSWORD_RESET" in [r["event"] for r in q(app, "SELECT event FROM login_logs")]
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 0   # dùng OTP thì không tốn mã khôi phục


def test_forgot_password_with_recovery_code_only_and_it_is_consumed(app):
    _, secret, codes = enroll(app, USER)
    assert "Đã đặt lại mật khẩu" in forgot(app, USER, codes[0])
    assert can_login(app, USER, NEW)
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 1


def test_forgot_wrong_or_empty_input_changes_nothing_and_counts(app):
    _, secret, codes = enroll(app, USER)
    fresh(app, USER)
    assert "còn 4 lần" in forgot(app, USER, "000000")                  # OTP sai
    assert "còn 3 lần" in forgot(app, USER, "0123456789")              # mã khôi phục sai
    assert "còn 2 lần" in forgot(app, USER, "abc")                     # linh tinh
    assert can_login(app, USER, PW) and not can_login(app, USER, NEW)
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 0


def test_forgot_recovery_code_is_single_use(app):
    _, secret, codes = enroll(app, USER)
    assert "Đã đặt lại mật khẩu" in forgot(app, USER, codes[0])
    assert "Đã đặt lại mật khẩu" not in forgot(app, USER, codes[0], new="Another#Pass99")


def test_forgot_totp_replay_rejected(app):
    _, secret, codes = enroll(app, USER)
    fresh(app, USER)
    tok = code_at(secret)
    assert "Đã đặt lại mật khẩu" in forgot(app, USER, tok)
    assert "Đã đặt lại mật khẩu" not in forgot(app, USER, tok, new="Another#Pass99")   # cùng mã OTP


def test_forgot_locks_after_5_failures_even_with_correct_data_later(app):
    _, secret, codes = enroll(app, USER)
    fresh(app, USER)
    for _ in range(4):
        forgot(app, USER, "000000")
    assert "khóa 15 phút" in forgot(app, USER, "000000")
    assert "bị khóa" in forgot(app, USER, codes[0])                    # đã khóa: đúng cũng không được
    assert not can_login(app, USER, NEW)


def test_forgot_unknown_email_and_no_mfa_account_look_the_same(app):
    c = app.test_client()
    c.post("/register", data={"email": "nomfa@example.com", "password": PW})   # chưa đăng ký MFA
    a = forgot(app, "ghost@example.com", "123456")
    b = forgot(app, "nomfa@example.com", "123456")
    assert "còn 4 lần" in a and "còn 4 lần" in b
    assert "tài khoản chưa đăng ký MFA" in b


def test_forgot_validates_new_password(app):
    _, secret, codes = enroll(app, USER)
    fresh(app, USER)
    assert "tối thiểu 10" in forgot(app, USER, code_at(secret), new="short")
    assert "không khớp" in forgot(app, USER, code_at(secret), new=NEW, confirm="khac-hoan-toan-123")
    assert can_login(app, USER, PW)


def test_forgot_page_has_single_input_for_otp_or_code(app):
    page = app.test_client().get("/forgot").get_data(as_text=True)
    assert page.count('name="code"') == 1 and 'name="token"' not in page and "hoặc" in page


# ---------- Cấp lại mã khôi phục ----------
def test_regenerate_recovery_codes_replaces_old_ones(app):
    c, secret, old = enroll(app, USER)
    fresh(app, USER)
    r = c.post("/profile/recovery-codes", data={"current_password": PW, "token": code_at(secret)})
    new = re.findall(r'<code class="rc">([0-9a-f]{10})</code>', r.get_data(as_text=True))
    assert len(new) == 8 and not set(new) & set(old)
    assert "Các mã cũ đã mất hiệu lực" in r.get_data(as_text=True)
    assert len(q(app, "SELECT id FROM recovery_codes")) == 8                    # mã cũ bị xóa hẳn
    fresh(app, USER)
    assert "Đã đặt lại mật khẩu" not in forgot(app, USER, old[0])   # mã cũ vô hiệu
    fresh(app, USER)
    assert "Đã đặt lại mật khẩu" in forgot(app, USER, new[0])
    assert "RECOVERY_REGENERATED" in [r["event"] for r in q(app, "SELECT event FROM login_logs")]


def test_regenerate_requires_password_and_totp(app):
    c, secret, old = enroll(app, USER)
    fresh(app, USER)
    c.post("/profile/recovery-codes", data={"current_password": "sai-mat-khau-1", "token": code_at(secret)})
    c.post("/profile/recovery-codes", data={"current_password": PW, "token": "000000"})
    assert len(q(app, "SELECT id FROM recovery_codes WHERE used=0")) == 8
    codes_after = {r["code_hash"] for r in q(app, "SELECT code_hash FROM recovery_codes")}
    assert len(codes_after) == 8                                                 # vẫn là bộ cũ
    assert [r["event"] for r in q(app, "SELECT event FROM login_logs")].count("RECOVERY_REGEN_FAIL") == 2


# ---------- Admin thêm người dùng ----------
def admin_client(app):
    set_mfa(app, False)
    c = app.test_client()
    c.post("/register", data={"email": ADMIN, "password": PW})
    login(c, ADMIN)
    return c


def test_admin_adds_user_without_2fa_but_user_still_must_enroll(app):
    a = admin_client(app)                                                        # 2 lớp tắt: admin chỉ dùng mật khẩu
    r = a.post("/admin/users/new", data={"email": "new@example.com", "password": PW, "role": "user",
                                         "display_name": "Người mới"}, follow_redirects=True)
    assert "Đã tạo tài khoản new@example.com" in r.get_data(as_text=True)
    row = q(app, "SELECT role, mfa_enabled, display_name FROM users WHERE email='new@example.com'")[0]
    assert (row["role"], row["mfa_enabled"], row["display_name"]) == ("user", 0, "Người mới")
    assert "ADMIN_CREATE_USER" in [r["event"] for r in q(app, "SELECT event FROM login_logs")]
    # bật 2 lớp: người dùng mới đăng nhập lần đầu bị buộc đăng ký TOTP
    set_mfa(app, True)
    u = app.test_client()
    r = login(u, "new@example.com")
    assert r.headers["Location"].endswith("/mfa/setup")
    assert u.get("/documents/", follow_redirects=False).status_code == 302       # chưa đăng ký thì chưa vào được trang nào
    u.get("/mfa/setup")
    with u.session_transaction() as s:
        secret = s["temp_secret"]
    u.post("/mfa/setup", data={"token": code_at(secret)})
    # lần đăng nhập sau: mật khẩu rồi mã TOTP như bình thường
    u2 = app.test_client()
    assert login(u2, "new@example.com").headers["Location"].endswith("/login/mfa")


def test_admin_add_user_validation_and_permission(app):
    a = admin_client(app)
    for data, msg in [({"email": "x", "password": PW}, "Email không hợp lệ"),
                      ({"email": "ok@example.com", "password": "ngan"}, "tối thiểu 10"),
                      ({"email": "ok@example.com", "password": PW, "role": "root"}, "Role không hợp lệ")]:
        assert msg in a.post("/admin/users/new", data=data).get_data(as_text=True)
    a.post("/admin/users/new", data={"email": "dup@example.com", "password": PW})
    assert "đã được đăng ký" in a.post("/admin/users/new", data={"email": "dup@example.com", "password": PW}).get_data(as_text=True)
    u = app.test_client()
    login(u, "dup@example.com")
    assert u.get("/admin/users/new").status_code == 403
    assert u.post("/admin/users/new", data={"email": "z@example.com", "password": PW}).status_code == 403


# ---------- Admin đặt lại MFA ----------
def test_admin_reset_mfa_forces_user_to_enroll_again(app):
    a = admin_client(app)
    _, secret, codes = enroll(app, USER)                                          # bật lại 2 lớp bên trong enroll
    set_mfa(app, False)                                                           # để admin xác thực lại bằng mật khẩu
    uid = q(app, "SELECT id FROM users WHERE email=?", USER)[0]["id"]
    assert "Đặt lại MFA" in a.get(f"/admin/users/{uid}/reset-mfa").get_data(as_text=True)
    assert "chưa đặt lại" in a.post(f"/admin/users/{uid}/reset-mfa", data={"password": "sai-sai-sai-1"},
                                    follow_redirects=True).get_data(as_text=True)
    assert q(app, "SELECT mfa_enabled FROM users WHERE id=?", uid)[0]["mfa_enabled"] == 1
    a.post(f"/admin/users/{uid}/reset-mfa", data={"password": PW})
    row = q(app, "SELECT mfa_enabled, totp_secret_enc FROM users WHERE id=?", uid)[0]
    assert row["mfa_enabled"] == 0 and row["totp_secret_enc"] is None
    assert q(app, "SELECT id FROM recovery_codes WHERE user_id=?", uid) == []
    assert "ADMIN_RESET_MFA" in [r["event"] for r in q(app, "SELECT event FROM login_logs")]
    set_mfa(app, True)
    assert login(app.test_client(), USER).headers["Location"].endswith("/mfa/setup")   # phải đăng ký lại


def test_admin_cannot_reset_own_mfa_and_user_cannot_reset_anyone(app):
    a = admin_client(app)
    me = q(app, "SELECT id FROM users WHERE email=?", ADMIN)[0]["id"]
    a.post(f"/admin/users/{me}/reset-mfa", data={"password": PW}, follow_redirects=True)
    c, _, _ = enroll(app, USER)
    assert c.post(f"/admin/users/{me}/reset-mfa", data={"password": PW}).status_code == 403