"""Bộ kiểm thử MFA — mỗi hàm tương ứng một ca kiểm thử (TC) trong báo cáo."""
import re, sqlite3
import pytest
from conftest import PW, enroll, login_pw, post, register, token, totp
from app import security as sec


def logged_in(client):
    return client.get("/documents").status_code == 200


def test_TC01_dang_nhap_dung_mat_khau_va_ma_dung(ctx):
    app, clock = ctx; c = app.test_client()
    secret, codes = enroll(c, clock)
    assert len(codes) == 10
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    assert not logged_in(c)
    clock.advance(31)                                    # sang time-step mới
    assert login_pw(c).status_code == 302
    r = post(c, "/login/mfa", {"mode": "totp", "code": totp(secret, clock())})
    assert r.status_code == 302 and logged_in(c)


def test_TC02_ma_sai_bi_tu_choi(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    clock.advance(31); login_pw(c)
    good = totp(secret, clock())
    bad = f"{(int(good) + 1) % 1_000_000:06d}"
    for wrong in (bad, "000000x", "", "12345"):
        r = post(c, "/login/mfa", {"mode": "totp", "code": wrong}, page="/login/mfa")
        assert r.status_code == 401
    assert not logged_in(c)


def test_TC03_ma_het_han_bi_tu_choi_nhung_lech_1_buoc_van_duoc(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    clock.advance(300); login_pw(c)
    old = totp(secret, clock() - 120)                    # sinh cách đây 2 phút -> hết hạn
    assert post(c, "/login/mfa", {"mode": "totp", "code": old}, page="/login/mfa").status_code == 401
    skew = totp(secret, clock() - 30)                    # lệch 1 bước (đồng hồ chậm 30s) -> chấp nhận
    assert post(c, "/login/mfa", {"mode": "totp", "code": skew}, page="/login/mfa").status_code == 302


def test_TC04_tai_su_dung_ma_da_dung_bi_tu_choi(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)                         # mã xác nhận lúc enroll đã tiêu thụ step hiện tại
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    login_pw(c)
    same = totp(secret, clock())                         # cùng mã, cùng time-step
    assert post(c, "/login/mfa", {"mode": "totp", "code": same}, page="/login/mfa").status_code == 401
    clock.advance(30)
    nxt = totp(secret, clock())
    assert post(c, "/login/mfa", {"mode": "totp", "code": nxt}, page="/login/mfa").status_code == 302
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    login_pw(c)                                          # replay mã vừa dùng
    assert post(c, "/login/mfa", {"mode": "totp", "code": nxt}, page="/login/mfa").status_code == 401


def test_TC05_mat_thiet_bi_dung_ma_khoi_phuc_mot_lan(ctx):
    app, clock = ctx; c = app.test_client()
    _, codes = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    login_pw(c)
    r = post(c, "/login/mfa", {"mode": "recovery", "code": codes[0].lower()}, page="/login/mfa")
    assert r.status_code == 302 and logged_in(c)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    login_pw(c)
    r = post(c, "/login/mfa", {"mode": "recovery", "code": codes[0]}, page="/login/mfa")
    assert r.status_code == 401 and not logged_in(c)     # dùng lại -> thất bại
    r = post(c, "/login/mfa", {"mode": "recovery", "code": codes[1]}, page="/login/mfa")
    assert r.status_code == 302                          # mã khác vẫn dùng được


def test_TC06_dat_lai_mfa_thu_hoi_secret_cu_va_dang_ky_lai(ctx):
    app, clock = ctx; c = app.test_client()
    old_secret, codes = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    r = post(c, "/mfa/reset", {"username": "alice", "password": PW, "code": codes[2]})
    assert r.status_code == 302
    login_pw(c)
    assert c.get("/login/mfa").status_code == 302        # chưa còn MFA -> bắt buộc setup lại
    _, html = token(c, "/mfa/setup")
    new_secret = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
    assert new_secret != old_secret
    clock.advance(60)
    # mã của secret cũ không kích hoạt được thiết bị mới
    assert post(c, "/mfa/setup", {"code": totp(old_secret, clock())}).status_code == 200
    assert not logged_in(c)
    assert post(c, "/mfa/setup", {"code": totp(new_secret, clock())}).status_code == 200
    assert logged_in(c)
    # recovery code cũ đã bị thu hồi
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]}); login_pw(c)
    assert post(c, "/login/mfa", {"mode": "recovery", "code": codes[3]}, page="/login/mfa").status_code == 401


def test_TC07_dat_lai_mfa_that_bai_khi_thieu_mot_trong_hai_bang_chung(ctx):
    app, clock = ctx; c = app.test_client()
    _, codes = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    assert post(c, "/mfa/reset", {"username": "alice", "password": "sai-mat-khau-123", "code": codes[0]}).status_code == 401
    assert post(c, "/mfa/reset", {"username": "alice", "password": PW, "code": "AAAAA-BBBBB"}).status_code == 401
    # mã khôi phục không bị tiêu hao khi mật khẩu sai -> vẫn dùng được
    assert post(c, "/mfa/reset", {"username": "alice", "password": PW, "code": codes[0]}).status_code == 302


def test_TC08_gioi_han_so_lan_thu_va_tu_mo_khoa(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    clock.advance(31); login_pw(c)
    for _ in range(5):
        assert post(c, "/login/mfa", {"mode": "totp", "code": "000000"}, page="/login/mfa").status_code == 401
    # lần 6 dùng mã ĐÚNG vẫn bị chặn
    r = post(c, "/login/mfa", {"mode": "totp", "code": totp(secret, clock())}, page="/login/mfa")
    assert r.status_code == 429 and not logged_in(c)
    assert login_pw(c).status_code == 429                 # bước mật khẩu cũng bị chặn
    clock.advance(15 * 60 + 5)                            # hết thời gian khóa
    assert login_pw(c).status_code == 302
    r = post(c, "/login/mfa", {"mode": "totp", "code": totp(secret, clock())}, page="/login/mfa")
    assert r.status_code == 302 and logged_in(c)


def test_TC09_khong_the_bo_qua_buoc_MFA(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    clock.advance(31); login_pw(c)                        # mới qua bước mật khẩu
    assert c.get("/documents").status_code == 302         # chưa vào được
    assert c.get("/account/recovery").status_code == 302
    clock.advance(6 * 60)                                 # phiên chờ MFA hết hạn (TTL 5 phút)
    r = post(c, "/login/mfa", {"mode": "totp", "code": totp(secret, clock())}, page="/login")
    assert r.status_code == 302 and not logged_in(c)


def test_TC10_luu_tru_an_toan_mat_khau_va_bi_mat_TOTP(ctx):
    app, clock = ctx; c = app.test_client()
    secret_a, _ = enroll(c, clock, "alice")
    c2 = app.test_client(); secret_b, _ = enroll(c2, clock, "bob")
    con = sqlite3.connect(app.config["DATABASE"]); con.row_factory = sqlite3.Row
    a, b = [con.execute("SELECT * FROM users WHERE username=?", (n,)).fetchone() for n in ("alice", "bob")]
    assert a["password_hash"].startswith("$argon2id$") and PW not in a["password_hash"]
    assert secret_a.encode() not in a["totp_secret_enc"]
    assert sec.decrypt_secret(app.master_key, a["id"], a["totp_secret_enc"]) == secret_a
    with pytest.raises(ValueError):                       # hoán đổi ciphertext giữa hai user -> tag sai
        sec.decrypt_secret(app.master_key, a["id"], b["totp_secret_enc"])
    flipped = bytearray(a["totp_secret_enc"]); flipped[-1] ^= 1
    with pytest.raises(ValueError):                       # sửa 1 bit -> bị phát hiện
        sec.decrypt_secret(app.master_key, a["id"], bytes(flipped))
    hashes = [r[0] for r in con.execute("SELECT code_hash FROM recovery_codes")]
    assert all(re.fullmatch(r"[0-9a-f]{64}", h) for h in hashes)  # chỉ lưu HMAC, không lưu mã gốc


def test_TC11_nhat_ky_dang_nhap_day_du_va_chong_sua_doi(ctx):
    app, clock = ctx; c = app.test_client()
    secret, _ = enroll(c, clock)
    c.post("/logout", data={"csrf_token": token(c, "/documents")[0]})
    login_pw(c, pw="sai-mat-khau-123")
    login_pw(c); post(c, "/login/mfa", {"mode": "totp", "code": "000000"}, page="/login/mfa")
    log = open(app.config["AUDIT_FILE"], encoding="utf-8").read()
    for ev in ("register", "mfa_enrolled", "login_success", "login_password_fail", "mfa_fail", "logout"):
        assert f'"event": "{ev}"' in log, ev
    assert secret not in log and PW not in log            # log không chứa bí mật
    with app.app_context():
        ok, _ = app.audit_verify()
        assert ok
    con = sqlite3.connect(app.config["DATABASE"])
    con.execute("UPDATE audit_log SET event='login_success' WHERE event='mfa_fail'"); con.commit()
    with app.app_context():
        ok, bad = app.audit_verify()
        assert not ok and bad is not None                 # sửa log bị phát hiện


def test_TC12_CSRF_va_mat_khau_yeu_va_khong_lo_ten_tai_khoan(ctx):
    app, clock = ctx; c = app.test_client()
    assert c.post("/register", data={"username": "eve", "password": PW}).status_code == 400   # thiếu CSRF
    assert register(c, "eve", "ngan").status_code == 400                                      # mật khẩu yếu
    register(c, "frank")
    r1 = login_pw(c, "frank", "sai-mat-khau-123").get_data(as_text=True)
    r2 = login_pw(c, "khong-ton-tai", "sai-mat-khau-123").get_data(as_text=True)
    strip = lambda h: re.sub(r'name="csrf_token" value="[^"]+"', "", h)
    assert strip(r1) == strip(r2)                         # cùng thông báo: không liệt kê tài khoản
