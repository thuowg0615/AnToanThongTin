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
def test_home_page_and_navbar_depend_on_role(app):
    a, u, _ = setup(app)
    home_a = a.get("/dashboard").get_data(as_text=True)
    home_u = u.get("/dashboard").get_data(as_text=True)
    for page in (home_a, home_u):            # trang chủ gọn: chỉ lời chào, không nút/thẻ chức năng, không phần Bảo mật
        assert "Xin chào" in page and "Bảo mật tài khoản" not in page
        assert 'class="card"' in page and "Trạng thái bảo mật" not in page
        assert page.count('class="navbar"') == 1
    # navbar: admin thấy 3 mục, user thấy Quản lý tài liệu và Nhật ký hoạt động (không có Quản lý tài khoản)
    for text in ("Quản lý tài khoản", "Quản lý tài liệu", "Nhật ký hoạt động"):
        assert text in home_a
    assert "Quản lý tài liệu" in home_u and "Nhật ký hoạt động" in home_u
    assert "Quản lý tài khoản" not in home_u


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
def test_everyone_can_view_all_documents_but_user_edits_only_own(app):
    a, u, clients = setup(app, extra=(USER2,))
    u2 = clients[USER2]
    u.post("/documents/new", data={"title": "Của user", "content": "nội dung"})
    doc_id = q(app, "SELECT id FROM documents")[0]["id"]
    # người khác xem được (danh sách có cột chủ sở hữu, trang chi tiết mở được)
    page = u2.get("/documents/").get_data(as_text=True)
    assert "Của user" in page and USER in page and "Chỉ xem" in page
    assert f"/documents/{doc_id}/edit" not in page and f"/documents/{doc_id}/delete" not in page
    assert u2.get(f"/documents/{doc_id}").status_code == 200
    # nhưng không sửa/xóa được tài liệu của người khác
    assert u2.get(f"/documents/{doc_id}/edit").status_code == 403
    assert u2.post(f"/documents/{doc_id}/edit", data={"title": "hack", "content": ""}).status_code == 403
    assert u2.get(f"/documents/{doc_id}/delete").status_code == 403
    assert u2.post(f"/documents/{doc_id}/delete", data={"password": PW}).status_code == 403
    assert q(app, "SELECT title FROM documents")[0]["title"] == "Của user"
    assert "DOC_DENIED" in events(app)
    # chủ sở hữu thấy nút Sửa/Xóa; admin sửa, xóa được mọi tài liệu
    assert f"/documents/{doc_id}/edit" in u.get("/documents/").get_data(as_text=True)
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


# 25
def test_navbar_hidden_before_login_and_logout_button_works(app):
    set_mfa(app, False)
    c = app.test_client()
    assert 'class="navbar"' not in c.get("/login").get_data(as_text=True)
    reg(c, ADMIN)
    login(c, ADMIN)
    page = c.get("/documents/").get_data(as_text=True)
    assert 'class="navbar"' in page and 'action="/logout"' in page
    assert c.post("/logout").status_code == 302
    assert not ok(c)


# 26
def test_audit_log_admin_sees_all_user_sees_only_own(app):
    a, u, _ = setup(app)
    u.post("/documents/new", data={"title": "T", "content": "x"})
    page_a = a.get("/admin/logs").get_data(as_text=True)
    assert "LOGIN_OK" in page_a and USER in page_a and ADMIN in page_a
    r = u.get("/admin/logs")
    assert r.status_code == 200
    page_u = r.get_data(as_text=True)
    assert "của bạn" in page_u and "LOGIN_OK" in page_u and "DOC_CREATE" in page_u
    assert ADMIN not in page_u            # không thấy hoạt động của admin
    assert "<th>Tài khoản</th>" not in page_u


# 27
def test_recovery_codes_page_has_no_navbar(app):
    set_mfa(app, True)
    c = app.test_client()
    reg(c, ADMIN)
    login(c, ADMIN)
    c.get("/mfa/setup")
    with c.session_transaction() as s:
        secret = s["temp_secret"]
    page = c.post("/mfa/setup", data={"token": code_at(secret, -1)}).get_data(as_text=True)
    assert 'class="rc"' in page and "Vào trang chính" in page
    assert 'class="navbar"' not in page


# 28
def test_profile_page_update_name_and_own_devices(app):
    _, u, _ = setup(app)
    page = u.get("/profile/").get_data(as_text=True)
    assert USER in page and "Thiết bị đã đăng nhập" in page and "Werkzeug" in page   # thiết bị của chính mình
    u.post("/profile/info", data={"display_name": "Nguyễn Văn A"})
    assert q(app, "SELECT display_name FROM users WHERE email=?", USER)[0]["display_name"] == "Nguyễn Văn A"
    assert "Nguyễn Văn A" in u.get("/dashboard").get_data(as_text=True)               # hiện ở navbar và trang chủ
    assert "PROFILE_UPDATE" in events(app)
    assert not app.test_client().get("/profile/").status_code == 200                  # chưa đăng nhập thì không vào được


# 29
def test_change_password_success_and_validation(app):
    _, u, _ = setup(app)
    base = {"current_password": PW, "new_password": "NewPassw0rd!!", "confirm_password": "NewPassw0rd!!"}
    for bad in ({"new_password": "ngan", "confirm_password": "ngan"},            # quá ngắn
                {"confirm_password": "KhacNhau12345"},                            # không khớp
                {"new_password": PW, "confirm_password": PW}):                    # trùng mật khẩu cũ
        u.post("/profile/password", data={**base, **bad})
    assert "PASSWORD_CHANGED" not in events(app)
    u.post("/profile/password", data=base)
    assert "PASSWORD_CHANGED" in events(app)
    old, new = app.test_client(), app.test_client()
    login(old, USER, PW)
    assert not ok(old)                       # mật khẩu cũ không còn dùng được
    login(new, USER, "NewPassw0rd!!")
    assert ok(new)


# 30
def test_change_password_wrong_current_counts_toward_lockout(app):
    _, u, _ = setup(app)
    for _i in range(5):
        u.post("/profile/password", data={"current_password": "sai-mat-khau", "new_password": "NewPassw0rd!!",
                                          "confirm_password": "NewPassw0rd!!"})
    assert events(app).count("PASSWORD_CHANGE_FAIL") == 5
    assert "LOCKED" in events(app)
    assert not ok(u)                         # bị đăng xuất và khóa tài khoản
    assert q(app, "SELECT password_hash FROM users WHERE email=?", USER)[0]["password_hash"].startswith("$argon2")


# 31
def test_change_password_requires_totp_when_mfa_on(app):
    set_mfa(app, True)
    c = app.test_client()
    reg(c, ADMIN)
    reg(c, USER)
    u = app.test_client()
    login(u, USER)
    secret = enroll(u)
    data = {"current_password": PW, "new_password": "NewPassw0rd!!", "confirm_password": "NewPassw0rd!!"}
    u.post("/profile/password", data=data)                                   # thiếu TOTP
    assert "PASSWORD_CHANGED" not in events(app)
    u.post("/profile/password", data={**data, "token": code_at(secret)})
    assert "PASSWORD_CHANGED" in events(app)


# 32
def test_lock_15_minutes_after_5_failures_and_admin_can_unlock(app):
    a, _, _ = setup(app)
    bad = app.test_client()
    for _i in range(5):
        login(bad, USER, "sai-mat-khau")
    left = q(app, "SELECT locked_until FROM users WHERE email=?", USER)[0]["locked_until"] - time.time()
    assert 14 * 60 < left <= 15 * 60                      # khóa đúng 15 phút
    login(bad, USER)                                       # mật khẩu đúng vẫn bị từ chối khi đang khóa
    assert not ok(bad) and "LOCKED_ATTEMPT" in events(app)
    page = a.get("/admin/users").get_data(as_text=True)
    assert "Khóa tạm" in page and "Mở khóa" in page
    a.post(f"/admin/users/{uid(app, USER)}/status", data={"active": "1"})
    login(bad, USER)
    assert ok(bad)


# 33
def test_logout_is_logged_and_shown_in_own_log(app):
    _, u, _ = setup(app)
    u.post("/logout")
    assert "LOGOUT" in events(app)
    v = app.test_client()
    login(v, USER)
    assert "LOGOUT" in v.get("/admin/logs").get_data(as_text=True)


def msg(resp):
    return re.search(r'<div class="flash">(.*?)</div>', resp.get_data(as_text=True), re.S).group(1)


# 34
def test_wrong_password_shows_remaining_attempts_then_lock_notice(app):
    setup(app)
    c = app.test_client()
    for left in (4, 3, 2, 1):
        assert f"Bạn còn {left} lần thử" in msg(login(c, USER, "sai-mat-khau"))
    last = msg(login(c, USER, "sai-mat-khau"))                       # lần sai thứ 5
    assert "bị khóa 15 phút" in last
    again = msg(login(c, USER, PW))                                   # đang khóa: mật khẩu đúng cũng bị từ chối
    assert "đang bị khóa" in again and "15 phút" in again


# 35
def test_unknown_email_gets_same_messages_no_enumeration(app):
    setup(app)
    known, unknown = app.test_client(), app.test_client()
    m_known = msg(login(known, USER, "sai-mat-khau"))
    m_unknown = msg(login(unknown, "khongtontai@example.com", "sai-mat-khau"))
    assert m_known == m_unknown                                       # giống hệt nhau
    for _i in range(3):                                               # lần sai thứ 2, 3, 4
        login(unknown, "khongtontai@example.com", "sai-mat-khau")
    assert "bị khóa 15 phút" in msg(login(unknown, "khongtontai@example.com", "sai-mat-khau"))
    assert "đang bị khóa" in msg(login(unknown, "khongtontai@example.com", "sai-mat-khau"))


# 36
def test_blocked_account_gets_blocked_notice(app):
    a, _, _ = setup(app)
    a.post(f"/admin/users/{uid(app, USER)}/status", data={"active": "0"})
    assert "bị chặn bởi quản trị viên" in msg(login(app.test_client(), USER))


# 37
def test_wrong_totp_shows_remaining_attempts_and_lock(app):
    set_mfa(app, True)
    c = app.test_client()
    reg(c, ADMIN)
    reg(c, USER)
    u = app.test_client()
    login(u, USER)
    secret = enroll(u)
    v = app.test_client()
    login(v, USER)                                                    # qua bước mật khẩu, chờ TOTP
    assert "Bạn còn 4 lần thử" in msg(v.post("/login/mfa", data={"token": "000000"}))
    for _i in range(3):
        v.post("/login/mfa", data={"token": "000000"})
    r = v.post("/login/mfa", data={"token": "000000"}, follow_redirects=True)   # lần sai thứ 5
    assert "bị khóa 15 phút" in msg(r)