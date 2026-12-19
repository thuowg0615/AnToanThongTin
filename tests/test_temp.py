"""Kiểm thử: đổi mật khẩu bằng OTP hoặc mã khôi phục, admin cấp mật khẩu tạm, email liên hệ ở trang Quên mật khẩu."""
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
    run(app, "UPDATE users SET last_totp_step=0 WHERE email=?", email)


def events(app):
    return [r["event"] for r in q(app, "SELECT event FROM login_logs ORDER BY id")]


def login(c, email, pw=PW):
    return c.post("/login", data={"email": email, "password": pw})


def enroll(app, email):
    c = app.test_client()
    c.post("/register", data={"email": email, "password": PW})
    set_mfa(app, True)
    login(c, email)
    c.get("/mfa/setup")
    with c.session_transaction() as s:
        secret = s["temp_secret"]
    r = c.post("/mfa/setup", data={"token": code_at(secret)})
    codes = re.findall(r'<code class="rc">([0-9a-f]{10})</code>', r.get_data(as_text=True))
    return c, secret, codes


def can_login_directly(app, email, pw):
    c = app.test_client()
    login(c, email, pw)
    return c.get("/dashboard").status_code == 200


# ---------- Đổi mật khẩu: OTP HOẶC mã khôi phục ----------
def chg(c, **kw):
    data = {"new_password": NEW, "confirm_password": NEW, **kw}
    return c.post("/profile/password", data=data, follow_redirects=True).get_data(as_text=True)


def test_change_password_with_otp_only_no_current_password(app):
    c, secret, codes = enroll(app, USER)
    fresh(app, USER)
    assert "Đã đổi mật khẩu" in chg(c, token=code_at(secret))
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 0     # OTP không tiêu thụ mã khôi phục
    set_mfa(app, False)
    assert can_login_directly(app, USER, NEW) and not can_login_directly(app, USER, PW)


def test_change_password_with_recovery_code_only_and_it_is_consumed(app):
    c, secret, codes = enroll(app, USER)
    assert "Đã đổi mật khẩu" in chg(c, code=codes[0])
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 1
    assert "PASSWORD_CHANGED" in events(app)
    assert "Đã đổi mật khẩu" not in chg(c, code=codes[0], new_password="Another#Pass99", confirm_password="Another#Pass99")


def test_change_password_needs_otp_or_valid_code_and_failures_count(app):
    c, secret, codes = enroll(app, USER)
    fresh(app, USER)
    for kw in ({}, {"token": "000000"}, {"code": "0123456789"}, {"current_password": PW}):   # mật khẩu cũ không còn đủ
        assert "Đã đổi mật khẩu" not in chg(c, **kw)
    assert events(app).count("PASSWORD_CHANGE_FAIL") == 4
    assert sum(r["used"] for r in q(app, "SELECT used FROM recovery_codes")) == 0
    set_mfa(app, False)
    assert can_login_directly(app, USER, PW)


def test_change_password_page_shows_otp_or_code_fields(app):
    c, _, _ = enroll(app, USER)
    page = c.get("/profile/").get_data(as_text=True)
    section = page.split("<h2>Đổi mật khẩu</h2>")[1].split("<h2>Mã khôi phục</h2>")[0]
    assert 'name="token"' in section and 'name="code"' in section and 'name="current_password"' not in section


# ---------- Admin cấp mật khẩu tạm ----------
def admin_and_user(app):
    """Admin đăng nhập (2 lớp tắt), user đã đăng ký MFA. Trả về (admin_client, user_id, secret, codes)."""
    set_mfa(app, False)
    a = app.test_client()
    a.post("/register", data={"email": ADMIN, "password": PW})
    _, secret, codes = enroll(app, USER)
    set_mfa(app, False)
    login(a, ADMIN)
    uid = q(app, "SELECT id FROM users WHERE email=?", USER)[0]["id"]
    return a, uid, secret, codes


def grant(a, uid, password=PW, reset=True):
    data = {"password": password}
    if reset:
        data["reset_mfa"] = "1"
    r = a.post(f"/admin/users/{uid}/temp-password", data=data)
    return r.get_data(as_text=True)


def temp_from(page):
    return re.search(r'<code class="rc">([A-Za-z0-9]{14})</code>', page).group(1)


def test_admin_grants_temp_password_user_must_change_then_enroll_new_mfa(app):
    a, uid, secret, codes = admin_and_user(app)
    assert "chưa cấp" in a.post(f"/admin/users/{uid}/temp-password", data={"password": "sai-sai-sai-1"},
                                follow_redirects=True).get_data(as_text=True)
    assert q(app, "SELECT must_change_password FROM users WHERE id=?", uid)[0][0] == 0   # sai xác thực: chưa đổi gì
    page = grant(a, uid)
    temp = temp_from(page)
    assert "Đã cấp mật khẩu tạm" in page
    assert "ADMIN_TEMP_PASSWORD" in events(app) and temp not in " ".join(r["detail"] or "" for r in q(app, "SELECT detail FROM login_logs"))
    row = q(app, "SELECT mfa_enabled, must_change_password FROM users WHERE id=?", uid)[0]
    assert (row["mfa_enabled"], row["must_change_password"]) == (0, 1)
    assert q(app, "SELECT id FROM recovery_codes WHERE user_id=?", uid) == []
    assert not can_login_directly(app, USER, PW)                                          # mật khẩu cũ vô hiệu

    u = app.test_client()
    r = login(u, USER, temp)
    assert r.status_code == 302
    for path in ("/dashboard", "/documents/", "/profile/", "/mfa/setup"):                # chưa đổi thì chỉ có trang đổi mật khẩu
        assert u.get(path).headers["Location"].endswith("/profile/force-change"), path
    assert u.get("/profile/force-change").status_code == 200
    assert "TEMP_PASSWORD_LOGIN" in events(app)
    for bad in ({"new_password": "ngan", "confirm_password": "ngan"},
                {"new_password": NEW, "confirm_password": "khac-nhau-123"},
                {"new_password": temp, "confirm_password": temp}):                            # trùng mật khẩu tạm
        assert u.post("/profile/force-change", data=bad).headers.get("Location") is None   # ở lại trang, báo lỗi
    r = u.post("/profile/force-change", data={"new_password": NEW, "confirm_password": NEW})
    assert r.status_code == 302 and "PASSWORD_CHANGED" in events(app)
    assert q(app, "SELECT must_change_password FROM users WHERE id=?", uid)[0][0] == 0
    # 2 lớp bật + đã reset MFA: bị buộc đăng ký MFA mới và nhận mã khôi phục mới
    set_mfa(app, True)
    assert u.get("/dashboard").headers["Location"].endswith("/mfa/setup")
    u.get("/mfa/setup")
    with u.session_transaction() as s:
        new_secret = s["temp_secret"]
    r = u.post("/mfa/setup", data={"token": code_at(new_secret)})
    assert len(re.findall(r'<code class="rc">', r.get_data(as_text=True))) == 8
    assert u.get("/dashboard").status_code == 200


def test_force_change_page_loads_when_2fa_on_and_mfa_was_reset(app):
    """Lỗi thực tế: 2 lớp bật + MFA đã bị đặt lại thì trang đổi mật khẩu bị lặp chuyển hướng."""
    a, uid, _, _ = admin_and_user(app)
    temp = temp_from(grant(a, uid))
    set_mfa(app, True)
    u = app.test_client()
    assert login(u, USER, temp).status_code == 302
    assert u.get("/profile/force-change").status_code == 200                              # không còn lặp
    assert u.get("/mfa/setup").headers["Location"].endswith("/profile/force-change")
    r = u.post("/profile/force-change", data={"new_password": NEW, "confirm_password": NEW})
    assert r.headers["Location"].endswith("/dashboard")
    assert u.get("/dashboard").headers["Location"].endswith("/mfa/setup")                 # đổi xong mới tới đăng ký MFA
    assert u.get("/mfa/setup").status_code == 200


def test_temp_password_without_mfa_reset_still_needs_otp_at_login(app):
    a, uid, secret, codes = admin_and_user(app)
    temp = temp_from(grant(a, uid, reset=False))
    set_mfa(app, True)
    assert q(app, "SELECT mfa_enabled FROM users WHERE id=?", uid)[0][0] == 1
    u = app.test_client()
    assert login(u, USER, temp).headers["Location"].endswith("/login/mfa")              # vẫn phải qua OTP
    fresh(app, USER)
    u.post("/login/mfa", data={"token": code_at(secret)})
    assert u.get("/dashboard").headers["Location"].endswith("/profile/force-change")


def test_temp_password_expires(app):
    a, uid, _, _ = admin_and_user(app)
    temp = temp_from(grant(a, uid))
    run(app, "UPDATE users SET temp_expires=? WHERE id=?", int(time.time()) - 1, uid)
    u = app.test_client()
    r = u.post("/login", data={"email": USER, "password": temp}, follow_redirects=True)
    assert "Mật khẩu tạm đã hết hạn" in r.get_data(as_text=True)
    assert u.get("/dashboard").status_code == 302 and "TEMP_PASSWORD_EXPIRED" in events(app)


def test_temp_password_clears_lock_and_only_admin_can_grant(app):
    a, uid, _, _ = admin_and_user(app)
    run(app, "UPDATE users SET locked_until=?, failed_attempts=3 WHERE id=?", int(time.time()) + 900, uid)
    temp = temp_from(grant(a, uid))
    row = q(app, "SELECT locked_until, failed_attempts FROM users WHERE id=?", uid)[0]
    assert (row["locked_until"], row["failed_attempts"]) == (0, 0)
    me = q(app, "SELECT id FROM users WHERE email=?", ADMIN)[0]["id"]
    a.post(f"/admin/users/{me}/temp-password", data={"password": PW})                    # không tự cấp cho chính mình
    assert q(app, "SELECT must_change_password FROM users WHERE id=?", me)[0][0] == 0
    u = app.test_client()
    login(u, USER, temp)
    u.post("/profile/force-change", data={"new_password": NEW, "confirm_password": NEW})
    assert u.get(f"/admin/users/{me}/temp-password").status_code == 403                  # user thường không cấp được


def test_users_page_has_temp_password_button(app):
    a, uid, _, _ = admin_and_user(app)
    assert f"/admin/users/{uid}/temp-password" in a.get("/admin/users").get_data(as_text=True)


# ---------- Email liên hệ ở trang Quên mật khẩu ----------
def test_forgot_page_shows_admin_contact_email(app):
    app.test_client().post("/register", data={"email": ADMIN, "password": PW})
    page = app.test_client().get("/forgot").get_data(as_text=True)
    assert ADMIN in page and "mật khẩu tạm thời hoặc mã khôi phục" in page              # mặc định: email admin đầu tiên
    app.config["ADMIN_CONTACT_EMAIL"] = "ho-tro@thanglong.example"
    page = app.test_client().get("/forgot").get_data(as_text=True)
    assert "ho-tro@thanglong.example" in page and ADMIN not in page