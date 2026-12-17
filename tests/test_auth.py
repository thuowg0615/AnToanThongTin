import re
import time

import pyotp

from app.db import get_db

EMAIL, PW = "a@example.com", "CorrectHorse#42"


def code_at(secret, offset=0):
    """Mã TOTP của bước hiện tại + offset (mỗi bước = 30s)."""
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30) + offset)


def register(c, email=EMAIL, pw=PW):
    return c.post("/register", data={"email": email, "password": pw})


def login(c, pw=PW, email=EMAIL):
    return c.post("/login", data={"email": email, "password": pw})


def is_logged_in(c):
    return c.get("/dashboard").status_code == 200


def user_row(app):
    with app.app_context():
        return get_db().execute("SELECT * FROM users WHERE email=?", (EMAIL,)).fetchone()


def events(app):
    with app.app_context():
        return [r["event"] for r in get_db().execute("SELECT event FROM login_logs ORDER BY id")]


def enable_mfa(app):
    """Đăng ký + bật MFA. Trả về (secret, recovery_codes)."""
    c = app.test_client()
    register(c)
    login(c)
    c.get("/mfa/setup")
    with c.session_transaction() as s:
        secret = s["temp_secret"]
    r = c.post("/mfa/setup", data={"token": code_at(secret, -1)})
    codes = re.findall(r'<code class="rc">([0-9a-f]{10})</code>', r.get_data(as_text=True))
    assert len(codes) == 8
    return secret, codes


# 1
def test_password_and_totp_ok(app):
    secret, _ = enable_mfa(app)
    c = app.test_client()
    login(c)
    c.post("/login/mfa", data={"token": code_at(secret)})
    assert is_logged_in(c)


# 2
def test_wrong_totp_rejected_and_logged(app):
    secret, _ = enable_mfa(app)
    c = app.test_client()
    login(c)
    c.post("/login/mfa", data={"token": "000000"})
    assert not is_logged_in(c)
    assert "TOTP_FAIL" in events(app)


# 3
def test_expired_totp_rejected(app):
    secret, _ = enable_mfa(app)
    c = app.test_client()
    login(c)
    c.post("/login/mfa", data={"token": code_at(secret, -4)})  # cũ hơn 2 phút
    assert not is_logged_in(c)


# 4
def test_totp_replay_rejected(app):
    secret, _ = enable_mfa(app)
    code = code_at(secret)
    c1 = app.test_client()
    login(c1)
    c1.post("/login/mfa", data={"token": code})
    assert is_logged_in(c1)
    c2 = app.test_client()
    login(c2)
    c2.post("/login/mfa", data={"token": code})  # dùng lại cùng mã
    assert not is_logged_in(c2)


# 5
def test_wrong_password_rejected(app):
    c = app.test_client()
    register(c)
    login(c, pw="saimatkhau123")
    assert not is_logged_in(c)
    assert user_row(app)["failed_attempts"] == 1
    assert "PASSWORD_FAIL" in events(app)


# 6
def test_lockout_after_5_failures(app):
    c = app.test_client()
    register(c)
    for _ in range(5):
        login(c, pw="saimatkhau123")
    assert user_row(app)["locked_until"] > time.time()
    login(c)  # mật khẩu đúng nhưng đang bị khóa
    assert not is_logged_in(c)
    assert "LOCKED" in events(app)


# 7
def test_recovery_code_logs_in_and_forces_mfa_reset(app):
    _, codes = enable_mfa(app)
    c = app.test_client()
    login(c)
    c.post("/login/recovery", data={"code": codes[0]})
    r = c.get("/dashboard")
    assert r.status_code == 302 and "/mfa/setup" in r.headers["Location"]


# 8
def test_recovery_code_single_use(app):
    _, codes = enable_mfa(app)
    c1 = app.test_client()
    login(c1)
    c1.post("/login/recovery", data={"code": codes[0]})
    c2 = app.test_client()
    login(c2)
    c2.post("/login/recovery", data={"code": codes[0]})
    assert c2.get("/dashboard").status_code == 302


# 9
def test_protected_page_blocked_after_step1_only(app):
    enable_mfa(app)
    c = app.test_client()
    login(c)
    r = c.get("/dashboard")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


# 10
def test_totp_secret_encrypted_in_db(app):
    secret, _ = enable_mfa(app)
    stored = user_row(app)["totp_secret_enc"]
    assert stored and secret not in stored
