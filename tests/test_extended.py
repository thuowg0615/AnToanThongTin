"""Kiểm thử mở rộng TC13–TC20: vai trò, step-up, phiên, thông báo, SOC."""
import sqlite3
from conftest import PW, enroll, login_pw, post, token, totp
from app import soc


def logged_in(c):
    return c.get("/documents").status_code == 200


def set_role(app, user, role):
    con = sqlite3.connect(app.config["DATABASE"])
    con.execute("UPDATE users SET role=? WHERE username=?", (role, user)); con.commit(); con.close()


def logout(c):
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})


def login_full(c, secret, clock, user="alice"):
    clock.advance(31)                                    # sang time-step mới để tránh replay
    login_pw(c, user)
    return post(c, "/login/mfa", {"mode": "totp", "code": totp(secret, clock())}, page="/login/mfa")


def test_TC13_phan_quyen_theo_vai_tro(ctx):
    app, clock = ctx; c = app.test_client()
    assert c.get("/admin/soc").status_code == 302                 # chưa đăng nhập
    enroll(c, clock)                                              # vai trò mặc định: student
    assert c.get("/admin/soc").status_code == 403
    assert c.get("/admin/users").status_code == 403
    log = open(app.config["AUDIT_FILE"], encoding="utf-8").read()
    assert '"event": "forbidden_admin"' in log


def test_TC14_admin_phai_xac_thuc_lai_step_up(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock); set_role(app, "alice", "admin"); logout(c)
    assert login_full(c, secret, clock).status_code == 302
    assert c.get("/admin/soc").status_code == 200                 # vừa đăng nhập bằng TOTP
    clock.advance(301)                                            # quá 5 phút (vẫn trong hạn phiên rảnh 10')
    r = c.get("/admin/soc")
    assert r.status_code == 302 and "/stepup" in r.headers["Location"]
    assert post(c, "/stepup?next=/admin/soc", {"code": "000000"}, page="/stepup").status_code == 401
    assert post(c, "/stepup?next=/admin/soc", {"code": totp(secret, clock())}, page="/stepup").status_code == 302
    assert c.get("/admin/soc").status_code == 200
    # open redirect bị chặn
    assert post(c, "/stepup?next=//evil.com", {"code": "000000"}, page="/stepup").status_code == 401


def test_TC15_quan_tri_khong_tu_reset_mfa(ctx):
    app, clock = ctx; c = app.test_client()
    secret, codes = enroll(c, clock); set_role(app, "alice", "admin"); logout(c)
    r = post(c, "/mfa/reset", {"username": "alice", "password": PW, "code": codes[0]})
    assert r.status_code == 401                                   # bị từ chối dù đủ mật khẩu + mã khôi phục
    login_pw(c)                                                   # mã khôi phục không bị tiêu hao
    assert post(c, "/login/mfa", {"mode": "recovery", "code": codes[0]}, page="/login/mfa").status_code == 302
    assert c.get("/admin/soc").status_code == 302                 # vào bằng mã khôi phục chưa đủ cho khu quản trị
    assert "/stepup" in c.get("/admin/soc").headers["Location"]
    assert '"event": "admin_self_reset_denied"' in open(app.config["AUDIT_FILE"], encoding="utf-8").read()


def test_TC16_phien_het_han_theo_vai_tro(ctx):
    app, clock = ctx; c = app.test_client()
    enroll(c, clock)
    clock.advance(29 * 60); assert logged_in(c)                   # student: giới hạn rảnh 30 phút
    clock.advance(31 * 60); assert not logged_in(c)               # quá 30 phút không hoạt động
    c2 = app.test_client(); secret, _ = enroll(c2, clock, "bob"); set_role(app, "bob", "admin")
    clock.advance(11 * 60)
    assert not logged_in(c2)                                      # admin: giới hạn 10 phút
    assert '"event": "session_expired"' in open(app.config["AUDIT_FILE"], encoding="utf-8").read()


def test_TC17_xem_va_thu_hoi_phien_dang_nhap(ctx):
    app, clock = ctx; a = app.test_client(); b = app.test_client()
    secret, _ = enroll(a, clock)
    assert login_full(b, secret, clock).status_code == 302        # thiết bị thứ hai
    assert logged_in(a) and logged_in(b)
    html = a.get("/account/sessions").get_data(as_text=True)
    assert html.count("Thu hồi</button>") == 1 and "Phiên này" in html
    post(a, "/account/sessions", {"which": "others"}, page="/account/sessions")
    assert logged_in(a) and not logged_in(b)                      # thiết bị kia bị đăng xuất ngay
    logout(a); assert not logged_in(a)                            # đăng xuất cũng thu hồi phiên phía máy chủ


def test_TC18_thong_bao_bao_mat_va_IP_moi(ctx):
    app, clock = ctx; c = app.test_client()
    secret, codes = enroll(c, clock); logout(c)
    login_pw(c); post(c, "/login/mfa", {"mode": "recovery", "code": codes[0]}, page="/login/mfa")
    html = c.get("/home").get_data(as_text=True)
    assert "Mã khôi phục vừa được dùng" in html
    assert "Mã khôi phục vừa được dùng" not in c.get("/home").get_data(as_text=True)   # chỉ hiện một lần
    logout(c)
    c.environ_base["REMOTE_ADDR"] = "203.0.113.7"                 # IP chưa từng thấy
    assert login_full(c, secret, clock).status_code == 302
    assert "IP mới: 203.0.113.7" in c.get("/home").get_data(as_text=True)


def test_TC19_quy_tac_phat_hien_SOC(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock); logout(c)
    spray = app.test_client(); spray.environ_base["REMOTE_ADDR"] = "198.51.100.9"
    for i in range(6):                                            # 1 IP thử 6 tài khoản
        login_pw(spray, f"nan{i}", "sai-mat-khau-123")
    clock.advance(31); login_pw(c)                                # mật khẩu đúng, mã sai 3 lần
    for _ in range(3):
        post(c, "/login/mfa", {"mode": "totp", "code": "000000"}, page="/login/mfa")
    with app.app_context():
        import app as appmod
        con = sqlite3.connect(app.config["DATABASE"]); con.row_factory = sqlite3.Row
        alerts = soc.detect(con, clock(), appmod.verify_chain(con))
    rules = {a["rule"]: a for a in alerts}
    assert rules["D1-SPRAY"]["subject"] == "198.51.100.9" and rules["D1-SPRAY"]["severity"] == "High"
    assert rules["D2-PW-OK-MFA-FAIL"]["subject"] == "alice"
    assert alerts[0]["severity"] == "High"                        # cảnh báo nặng nhất xếp đầu
    assert soc.severity("login_password_fail") == "Low" and soc.severity("mfa_reset") == "Medium"


def test_TC20_quan_tri_mo_khoa_va_reset_MFA_nguoi_dung(ctx):
    app, clock = ctx; adm = app.test_client(); usr = app.test_client()
    a_secret, _ = enroll(adm, clock, "quantri"); set_role(app, "quantri", "admin"); logout(adm)
    u_secret, _ = enroll(usr, clock, "sv01")
    assert login_full(adm, a_secret, clock, "quantri").status_code == 302
    html = adm.get("/admin/soc").get_data(as_text=True)
    assert "Chuỗi băm hợp lệ" in html
    # sv01 đang đăng nhập; admin thu hồi MFA -> phiên của sv01 bị cắt ngay
    uid = sqlite3.connect(app.config["DATABASE"]).execute("SELECT id FROM users WHERE username='sv01'").fetchone()[0]
    assert logged_in(usr)
    post(adm, f"/admin/users/{uid}/reset_mfa", {}, page="/admin/users")
    assert not logged_in(usr)
    row = sqlite3.connect(app.config["DATABASE"]).execute("SELECT mfa_enabled,totp_secret_enc FROM users WHERE id=?", (uid,)).fetchone()
    assert row == (0, None)
    login_pw(usr, "sv01")                                         # phải đăng ký MFA lại + có thông báo
    assert usr.get("/login/mfa").status_code == 302
    # mở khóa
    for _ in range(5):
        login_pw(app.test_client(), "sv01", "sai-mat-khau-123")
    assert login_pw(app.test_client(), "sv01").status_code == 429
    post(adm, f"/admin/users/{uid}/unlock", {}, page="/admin/users")
    assert login_pw(app.test_client(), "sv01").status_code == 302
    # tự reset MFA của chính mình bị từ chối
    my = sqlite3.connect(app.config["DATABASE"]).execute("SELECT id FROM users WHERE username='quantri'").fetchone()[0]
    post(adm, f"/admin/users/{my}/reset_mfa", {}, page="/admin/users")
    assert sqlite3.connect(app.config["DATABASE"]).execute("SELECT mfa_enabled FROM users WHERE id=?", (my,)).fetchone()[0] == 1
