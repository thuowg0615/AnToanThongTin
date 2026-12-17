"""Kiểm thử trang chủ theo role, quản lý tài khoản (admin) và quản lý tài liệu."""
import re
import time

import pyotp

from app.db import get_db

PW = "CorrectHorse#42"
ADMIN, USER, USER2 = "admin@example.com", "user@example.com", "user2@example.com"


def code_at(secret, offset=0):
    return pyotp.TOTP(secret).generate_otp(int(time.time() // 30) + offset)


def reg(c, email):
    return c.post("/register", data={"email": email, "password": PW})


def login(c, email, pw=PW):
    return c.post("/login", data={"email": email, "password": pw})


def ok(c, path="/dashboard"):
    return c.get(path).status_code == 200


def q(app, sql, *params):
    with app.app_context():
        return get_db().execute(sql, params).fetchall()


def uid(app, email):
    return q(app, "SELECT id FROM users WHERE email=?", email)[0]["id"]


def set_mfa(app, enabled):
    """Bật/tắt xác thực 2 lớp toàn hệ thống (trực tiếp trong DB, để dựng tình huống kiểm thử)."""
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO settings(key, value) VALUES('mfa_required', ?)"
                   " ON CONFLICT(key) DO UPDATE SET value=excluded.value", ("1" if enabled else "0",))
        db.commit()


def events(app):
    return [r["event"] for r in q(app, "SELECT event FROM login_logs ORDER BY id")]


def setup(app, extra=()):
    """Admin (tài khoản đăng ký đầu tiên) + user thường; 2 lớp đang TẮT; tất cả đã đăng nhập."""
    set_mfa(app, False)
    clients = {}
    for email in (ADMIN, USER, *extra):
        c = app.test_client()
        reg(c, email)
        login(c, email)
        assert ok(c), email
        clients[email] = c
    return clients[ADMIN], clients[USER], clients


# 11
def test_first_account_is_admin_others_are_users(app):
    setup(app)
    roles = {r["email"]: r["role"] for r in q(app, "SELECT email, role FROM users")}
    assert roles == {ADMIN: "admin", USER: "user"}


# 12
def test_home_page_content_depends_on_role(app):
    a, u, _ = setup(app)
    home_a = a.get("/dashboard").get_data(as_text=True)
    home_u = u.get("/dashboard").get_data(as_text=True)
    assert "Quản lý tài khoản" in home_a and "Quản lý tài liệu" in home_a
    assert "Quản lý tài liệu" in home_u and "Quản lý tài khoản" not in home_u
    for page in (home_a, home_u):            # trang chủ gọn: không tiêu đề, không phần Bảo mật, không link trên đầu
        assert "Xin chào" in page and "Bảo mật tài khoản" not in page
        assert "<h1>Trang chủ</h1>" not in page
        assert 'class="nav"' in page and page.count('href="/admin/users"') == (1 if page is home_a else 0)


# 13
def test_user_cannot_access_admin_pages(app):
    _, u, _ = setup(app)
    assert u.get("/admin/users").status_code == 403
    assert u.post(f"/admin/users/{uid(app, ADMIN)}/status", data={"active": "0"}).status_code == 403
    assert q(app, "SELECT is_active FROM users WHERE email=?", ADMIN)[0]["is_active"] == 1
    assert "ADMIN_DENIED" in events(app)


# 14
def test_admin_can_list_and_view_accounts(app):
    a, _, _ = setup(app)
    page = a.get("/admin/users").get_data(as_text=True)
    assert ADMIN in page and USER in page
    assert a.get(f"/admin/users/{uid(app, USER)}").status_code == 200
    assert a.get("/admin/users/9999").status_code == 404


# 15
def test_admin_block_kicks_user_and_unblock_restores(app):
    a, u, _ = setup(app)
    a.post(f"/admin/users/{uid(app, USER)}/status", data={"active": "0"})
    assert not ok(u)                       # phiên đang mở bị vô hiệu ngay
    fresh = app.test_client()
    login(fresh, USER)
    assert not ok(fresh)                   # không đăng nhập được
    a.post(f"/admin/users/{uid(app, USER)}/status", data={"active": "1"})
    login(fresh, USER)
    assert ok(fresh)
    assert {"ADMIN_BLOCK", "ADMIN_UNBLOCK"} <= set(events(app))


# 16
def test_admin_changes_role_effective_immediately(app):
    a, u, _ = setup(app)
    assert u.get("/admin/users").status_code == 403
    a.post(f"/admin/users/{uid(app, USER)}/role", data={"role": "admin"})
    assert u.get("/admin/users").status_code == 200   # role đọc từ DB, không cần đăng nhập lại
    a.post(f"/admin/users/{uid(app, USER)}/role", data={"role": "user"})
    assert u.get("/admin/users").status_code == 403
    assert "ADMIN_SET_ROLE" in events(app)


# 17
def test_admin_cannot_act_on_self(app):
    a, _, _ = setup(app)
    me = uid(app, ADMIN)
    a.post(f"/admin/users/{me}/status", data={"active": "0"})
    a.post(f"/admin/users/{me}/role", data={"role": "user"})
    a.post(f"/admin/users/{me}/delete", data={"password": PW})
    row = q(app, "SELECT role, is_active FROM users WHERE id=?", me)[0]
    assert (row["role"], row["is_active"]) == ("admin", 1)
    assert ok(a)


# 18
def test_delete_account_requires_reauth_and_cascades(app):
    a, u, _ = setup(app)
    u.post("/documents/new", data={"title": "T", "content": "x"})
    target = uid(app, USER)
    a.post(f"/admin/users/{target}/delete", data={"password": "saimatkhau123"})
    assert q(app, "SELECT COUNT(*) AS n FROM users WHERE id=?", target)[0]["n"] == 1
    a.post(f"/admin/users/{target}/delete", data={"password": PW})
    assert q(app, "SELECT COUNT(*) AS n FROM users WHERE id=?", target)[0]["n"] == 0
    assert q(app, "SELECT COUNT(*) AS n FROM documents")[0]["n"] == 0   # xóa theo
    assert "ADMIN_DELETE_USER" in events(app)
    assert q(app, "SELECT COUNT(*) AS n FROM login_logs WHERE user_id=?", target)[0]["n"] > 0  # log còn
    assert not ok(u)                                                       # phiên cũ vô hiệu


# 19
def test_mfa_on_forces_totp_enrollment_at_login(app):
    c = app.test_client()
    reg(c, ADMIN)
    reg(c, USER)
    u = app.test_client()
    login(u, USER)                         # mặc định 2 lớp BẬT, chưa có TOTP
    r = u.get("/dashboard")
    assert r.status_code == 302 and "/mfa/setup" in r.headers["Location"]
    assert u.get("/mfa/setup").status_code == 200


def enroll(c):
    c.get("/mfa/setup")
    with c.session_transaction() as s:
        secret = s["temp_secret"]
    r = c.post("/mfa/setup", data={"token": code_at(secret, -1)})
    assert len(re.findall(r'class="rc"', r.get_data(as_text=True))) == 8
    return secret


# 20
def test_admin_toggles_mfa_for_all_accounts(app):
    a, _, _ = setup(app)
    set_mfa(app, True)
    for email in (ADMIN, USER):            # đăng ký TOTP cho cả hai tài khoản
        c = app.test_client()
        login(c, email)
        secret = enroll(c)
        if email == USER:
            user_secret = secret
        else:
            a = c
    # 2 lớp đang bật: chỉ mật khẩu là chưa đủ
    u2 = app.test_client()
    login(u2, USER)
    assert not ok(u2)
    # admin TẮT: mọi tài khoản chỉ cần mật khẩu
    a.post("/admin/security/mfa", data={"enabled": "0"})
    u3 = app.test_client()
    login(u3, USER)
    assert ok(u3)
    # admin BẬT lại: lại đòi TOTP
    a.post("/admin/security/mfa", data={"enabled": "1"})
    assert "Tắt xác thực 2 lớp" in a.get("/admin/users").get_data(as_text=True)   # nút đổi theo trạng thái
    u4 = app.test_client()
    login(u4, USER)
    assert not ok(u4)
    u4.post("/login/mfa", data={"token": code_at(user_secret)})
    assert ok(u4)
    assert {"ADMIN_MFA_OFF", "ADMIN_MFA_ON"} <= set(events(app))


# 20b
def test_only_admin_can_toggle_mfa_and_button_shows_state(app):
    a, u, _ = setup(app)
    assert u.post("/admin/security/mfa", data={"enabled": "1"}).status_code == 403
    page = a.get("/admin/users").get_data(as_text=True)
    assert "Bảo mật tài khoản" in page and "Bật xác thực 2 lớp" in page       # đang tắt -> nút Bật
    assert "Đổi xác thực" not in page                                          # không còn nút theo từng tài khoản


# 20c
def test_turning_mfa_on_forces_enrollment_of_open_sessions(app):
    a, u, _ = setup(app)
    a.post("/admin/security/mfa", data={"enabled": "1"})
    r = u.get("/dashboard")                # user đang đăng nhập nhưng chưa có TOTP
    assert r.status_code == 302 and "/mfa/setup" in r.headers["Location"]
    r = a.get("/dashboard")
    assert r.status_code == 302 and "/mfa/setup" in r.headers["Location"]


# 21
def test_invalid_role_or_level_rejected(app):
    a, _, _ = setup(app)
    t = uid(app, USER)
    assert a.post(f"/admin/users/{t}/role", data={"role": "root"}).status_code == 400
    assert a.post(f"/admin/users/{t}/auth-level", data={"level": "1"}).status_code == 404  # route đã bỏ


# 22
def test_user_document_crud_with_reauth_on_delete(app):
    _, u, _ = setup(app)
    r = u.post("/documents/new", data={"title": "Báo cáo", "content": "nội dung"})
    assert r.status_code == 302
    doc_id = q(app, "SELECT id FROM documents")[0]["id"]
    assert "Báo cáo" in u.get("/documents/").get_data(as_text=True)
    u.post(f"/documents/{doc_id}/edit", data={"title": "Báo cáo v2", "content": "mới"})
    assert q(app, "SELECT title FROM documents")[0]["title"] == "Báo cáo v2"
    u.post(f"/documents/{doc_id}/delete", data={"password": "sai-mat-khau"})
    assert len(q(app, "SELECT id FROM documents")) == 1
    u.post(f"/documents/{doc_id}/delete", data={"password": PW})
    assert q(app, "SELECT id FROM documents") == []


# 23
def test_user_cannot_touch_others_documents_but_admin_can(app):
    a, u, clients = setup(app, extra=(USER2,))
    u2 = clients[USER2]
    u.post("/documents/new", data={"title": "Của user", "content": "bí mật"})
    doc_id = q(app, "SELECT id FROM documents")[0]["id"]
    assert u2.get(f"/documents/{doc_id}").status_code == 404
    assert u2.post(f"/documents/{doc_id}/edit", data={"title": "hack", "content": ""}).status_code == 404
    assert "Của user" not in u2.get("/documents/").get_data(as_text=True)
    assert q(app, "SELECT title FROM documents")[0]["title"] == "Của user"
    # admin xem, sửa, xóa được tài liệu của người khác
    assert "Của user" in a.get("/documents/").get_data(as_text=True)
    a.post(f"/documents/{doc_id}/edit", data={"title": "Admin sửa", "content": "ok"})
    assert q(app, "SELECT title FROM documents")[0]["title"] == "Admin sửa"
    a.post(f"/documents/{doc_id}/delete", data={"password": PW})
    assert q(app, "SELECT id FROM documents") == []


# 24
def test_document_content_is_escaped(app):
    _, u, _ = setup(app)
    u.post("/documents/new", data={"title": "<script>alert(1)</script>", "content": "<img src=x onerror=alert(1)>"})
    doc_id = q(app, "SELECT id FROM documents")[0]["id"]
    page = u.get(f"/documents/{doc_id}").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page and "<img src=x" not in page
