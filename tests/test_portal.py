"""Kiểm thử TC21–TC34: dữ liệu nghiệp vụ, mã hóa at-rest, nhật ký thay đổi, quản trị."""
import base64, os, re, sqlite3
from conftest import PW, enroll, login_pw, post, token, totp
from app import security as sec, verify_change_chain, verify_chain
from app.env import bootstrap_env

NEW_PW = "Mat-khau-Moi-Rat-Dai-2027!"


def db(app):
    con = sqlite3.connect(app.config["DATABASE"]); con.row_factory = sqlite3.Row
    return con


def uid(app, name):
    return db(app).execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]


def set_role(app, name, role):
    con = db(app); con.execute("UPDATE users SET role=? WHERE username=?", (role, name)); con.commit()


def world(app, clock):
    """Dựng 4 tài khoản đã đăng nhập: alice, bob (sinh viên), gv (giảng viên), root (quản trị)."""
    w = {}
    for name, role in (("alice", "student"), ("bob", "student"), ("gv01", "lecturer"), ("root", "admin")):
        c = app.test_client()
        secret, codes = enroll(c, clock, name)
        if role != "student":
            set_role(app, name, role)
        w[name] = dict(c=c, secret=secret, codes=codes)
    return w


def add_grade(c, student_id, code="CS101", name="Lập trình", credits=3, term="2026-1", score="8.0"):
    return post(c, f"/staff/students/{student_id}/grades",
                {"course_code": code, "course_name": name, "credits": credits, "term": term, "score": score})


def page(c, path):
    return c.get(path).get_data(as_text=True)


def test_TC21_ho_so_ma_hoa_va_ghi_thay_doi(ctx):
    app, clock = ctx; w = world(app, clock); a = w["alice"]["c"]
    assert post(a, "/profile", {"full_name": "Alice Nguyen", "email": "khong-hop-le", "phone": "", "address": ""}).status_code == 400
    r = post(a, "/profile", {"full_name": "Alice Nguyen", "email": "alice.moi@example.edu", "phone": "0912345678",
                             "address": "12 Tràng Tiền, Hà Nội"})
    assert r.status_code == 302
    raw = db(app).execute("SELECT * FROM users WHERE username='alice'").fetchone()
    blob = b"".join(bytes(raw[k]) for k in ("email_enc", "phone_enc", "address_enc"))
    for plain in (b"alice.moi@example.edu", b"0912345678", "Tràng Tiền".encode()):
        assert plain not in blob                                   # PII được mã hóa trong CSDL
    assert "0912345678" in page(a, "/profile")                     # nhưng chủ tài khoản xem được
    ch = db(app).execute("SELECT * FROM change_log WHERE entity='profile' ORDER BY id DESC").fetchone()
    assert b"0912345678" not in bytes(ch["changes_enc"]) and "Điện thoại" in ch["fields"]
    tok, _ = token(a, "/profile")
    again = a.post("/profile", data={"csrf_token": tok, "full_name": "Alice Nguyen", "email": "alice.moi@example.edu",
                                     "phone": "0912345678", "address": "12 Tràng Tiền, Hà Nội"}, follow_redirects=True)
    assert "Không có thay đổi nào để lưu" in again.get_data(as_text=True)
    assert db(app).execute("SELECT COUNT(*) FROM change_log WHERE entity='profile'").fetchone()[0] == 1   # không đổi gì thì không ghi


def test_TC22_diem_chi_xem_duoc_cua_chinh_minh_va_ma_hoa(ctx):
    app, clock = ctx; w = world(app, clock); gv, a, b = w["gv01"]["c"], w["alice"]["c"], w["bob"]["c"]
    ida = uid(app, "alice")
    assert add_grade(gv, ida, "CS101", "Lập trình", 3, "2026-1", "8.0").status_code == 302
    add_grade(gv, ida, "MA101", "Giải tích", 2, "2026-1", "9.0")
    add_grade(gv, ida, "XX1", "Sai điểm", 2, "2026-1", "11")                                  # điểm không hợp lệ
    add_grade(gv, ida, "CS101", "Lập trình", 3, "2026-1", "7.0")                              # trùng môn/học kỳ
    assert db(app).execute("SELECT COUNT(*) FROM grades").fetchone()[0] == 2
    raw = b"".join(bytes(r[0]) for r in db(app).execute("SELECT score_enc FROM grades"))
    assert b"8.0" not in raw and b"9.0" not in raw                                          # điểm mã hóa
    html = page(a, "/grades")
    assert "Lập trình" in html and "<b>8.0</b>" in html and "8.4" in html                    # GPA = (8*3+9*2)/5
    assert "Chưa có điểm" in page(b, "/grades") and "Lập trình" not in page(b, "/grades")   # bob không thấy điểm alice
    assert a.get("/staff/grades").status_code == 403 and a.get(f"/staff/students/{ida}/grades").status_code == 403
    assert post(a, "/staff/grades/1/update", {"score": "10", "course_name": "x" * 3, "credits": 3, "term": "2026-1"},
                page="/grades").status_code == 403                                             # sinh viên không tự sửa điểm
    assert gv.get("/staff/grades?q=ALICE").get_data(as_text=True).count("Nhập / sửa điểm") == 1


def test_TC23_quan_tri_thay_doi_diem_va_thay_diff(ctx):
    app, clock = ctx; w = world(app, clock); gv, a, root = w["gv01"]["c"], w["alice"]["c"], w["root"]["c"]
    ida = uid(app, "alice")
    add_grade(gv, ida, "CS101", "Lập trình", 3, "2026-1", "8.0")
    gid = db(app).execute("SELECT id FROM grades").fetchone()[0]
    post(gv, f"/staff/grades/{gid}/update", {"course_name": "Lập trình", "credits": 3, "term": "2026-1", "score": "9.5"},
         page=f"/staff/students/{ida}/grades")
    html = page(root, "/admin/changes")
    assert "gv01" in html and "alice" in html and "8.0" in html and "9.5" in html and "grade / updated" in html
    assert "Chuỗi băm hợp lệ" in html
    assert "9.5" in page(a, "/history") and "8.0" in page(a, "/history")                        # sinh viên thấy điểm mình bị đổi
    assert "vừa được thay đổi bởi gv01" in page(a, "/home")
    for s in ("9.0", "9.1", "9.2", "9.3"):                                                    # sửa dồn dập
        post(gv, f"/staff/grades/{gid}/update", {"course_name": "Lập trình", "credits": 3, "term": "2026-1", "score": s},
             page=f"/staff/students/{ida}/grades")
    assert "D8-BULK-GRADE-CHANGE" in page(root, "/admin/soc")
    post(gv, f"/staff/grades/{gid}/delete", {}, page=f"/staff/students/{ida}/grades")
    last = db(app).execute("SELECT * FROM change_log ORDER BY id DESC").fetchone()
    assert last["action"] == "deleted" and "grade_deleted" in open(app.config["AUDIT_FILE"], encoding="utf-8").read()
    assert verify_change_chain(db(app))[0]


def test_TC24_tai_lieu_crud_ma_hoa_va_chong_IDOR_XSS(ctx):
    app, clock = ctx; w = world(app, clock); a, b, gv = w["alice"]["c"], w["bob"]["c"], w["gv01"]["c"]
    r = post(a, "/documents/new", {"title": "<script>alert(1)</script>", "category": "Học tập", "body": "Mật khẩu wifi: bi-mat-123",
                                   "visibility": "course"})
    did = int(r.headers["Location"].rsplit("/", 1)[1])
    row = db(app).execute("SELECT * FROM documents WHERE id=?", (did,)).fetchone()
    assert row["body"] == "" and b"bi-mat-123" not in bytes(row["body_enc"])                   # nội dung mã hóa
    assert row["visibility"] == "private"                                                       # sinh viên không tự chia sẻ cả lớp
    html = page(a, f"/documents/{did}")
    assert "bi-mat-123" in html and "<script>alert" not in html and "&lt;script&gt;" in html   # XSS bị escape
    assert b.get(f"/documents/{did}").status_code == 404                                       # IDOR: xem
    assert post(b, f"/documents/{did}/edit", {"title": "hack", "body": "x"}, page="/documents/new").status_code == 404
    assert post(b, f"/documents/{did}/delete", {}, page="/documents/new").status_code == 404
    assert db(app).execute("SELECT COUNT(*) FROM documents").fetchone()[0] == 1
    post(a, f"/documents/{did}/edit", {"title": "Ghi chú wifi", "category": "Ghi chú", "body": "Mật khẩu mới: bi-mat-456"})
    ch = db(app).execute("SELECT * FROM change_log WHERE entity='document' AND action='updated'").fetchone()
    assert "Nội dung" in ch["fields"] and b"bi-mat-456" not in bytes(ch["changes_enc"])
    post(gv, "/documents/new", {"title": "Đề cương", "category": "Học tập", "body": "Chương 1", "visibility": "course"})
    shared = int(db(app).execute("SELECT id FROM documents WHERE title='Đề cương'").fetchone()[0])
    assert "Đề cương" in page(b, "/documents") and b.get(f"/documents/{shared}").status_code == 200
    assert post(b, f"/documents/{shared}/edit", {"title": "x", "body": "y"}, page="/documents/new").status_code == 404
    post(a, f"/documents/{did}/delete", {}, page="/documents")
    assert db(app).execute("SELECT COUNT(*) FROM documents WHERE id=?", (did,)).fetchone()[0] == 0
    assert db(app).execute("SELECT action FROM change_log WHERE entity='document' ORDER BY id DESC").fetchone()[0] == "deleted"


def test_TC25_nhat_ky_thay_doi_chong_sua_va_SOC_canh_bao(ctx):
    app, clock = ctx; w = world(app, clock); root = w["root"]["c"]
    post(w["alice"]["c"], "/documents/new", {"title": "Ghi chú", "category": "Khác", "body": "nội dung gốc"})
    assert verify_change_chain(db(app))[0] and verify_chain(db(app))[0]
    con = db(app); con.execute("UPDATE change_log SET target_name='bob' WHERE entity='document'"); con.commit()   # kẻ tấn công đổi đối tượng
    ok, bad = verify_change_chain(db(app)); assert not ok and bad
    html = page(root, "/admin/soc")
    assert "D6-LOG-TAMPER" in html and "change_log #" in html
    con.execute("UPDATE change_log SET changes_enc=?", (b"\x02" + os.urandom(40),)); con.commit()
    assert "(không có chi tiết)" in page(root, "/admin/changes")           # dữ liệu hỏng không làm sập trang quản trị


def test_TC26_quan_tri_xem_ho_so_nguoi_khac(ctx):
    app, clock = ctx; w = world(app, clock); root, a = w["root"]["c"], w["alice"]["c"]
    post(a, "/profile", {"full_name": "Alice Nguyen", "email": "alice@example.edu", "phone": "0987654321", "address": ""})
    a.environ_base["HTTP_USER_AGENT"] = "Mozilla/5.0 (Windows NT 10.0; Win64) Chrome/120.0 Safari/537.36"
    clock.advance(31); login_pw(a, "alice"); post(a, "/login/mfa", {"mode": "totp", "code": totp(w["alice"]["secret"], clock())}, page="/login/mfa")
    html = page(root, f"/admin/users/{uid(app, 'alice')}")
    assert "0987654321" in html and "alice@example.edu" in html                                  # admin giải mã được để kiểm tra
    assert "Chrome/Windows" in html and "Test client" in html                                    # ghi nhận 2 thiết bị
    assert "Đăng nhập thành công" in html and "profile / updated" in html
    assert "admin_view_user" in open(app.config["AUDIT_FILE"], encoding="utf-8").read()          # việc xem cũng bị ghi log
    assert a.get(f"/admin/users/{uid(app, 'alice')}").status_code == 403


def test_TC27_khoa_tai_khoan_boi_quan_tri(ctx):
    app, clock = ctx; w = world(app, clock); root, a = w["root"]["c"], w["alice"]["c"]
    ida, idr = uid(app, "alice"), uid(app, "root")
    post(root, f"/admin/users/{idr}/lock_account", {"reason": "x"}, page="/admin/users")
    assert db(app).execute("SELECT locked FROM users WHERE username='root'").fetchone()[0] == 0   # không tự khóa mình
    post(root, f"/admin/users/{ida}/lock_account", {"reason": "Nghi ngờ chiếm tài khoản"}, page="/admin/users")
    assert a.get("/home").status_code == 302                                                  # phiên đang mở bị cắt
    clock.advance(31); r = login_pw(a, "alice")
    assert r.status_code == 403 and "Nghi ngờ chiếm tài khoản" in r.get_data(as_text=True)
    assert "login_blocked_locked" in open(app.config["AUDIT_FILE"], encoding="utf-8").read()
    post(root, f"/admin/users/{ida}/unlock_account", {}, page="/admin/users")
    assert login_pw(a, "alice").status_code == 302
    acts = [r[0] for r in db(app).execute("SELECT action FROM change_log WHERE entity='account'")]
    assert acts == ["locked", "unlocked"]


def test_TC28_tat_bat_lai_MFA_theo_chinh_sach(ctx):
    app, clock = ctx; w = world(app, clock); a, gv = w["alice"]["c"], w["gv01"]["c"]
    sa = w["alice"]["secret"]; clock.advance(31)
    assert post(a, "/account/mfa/disable", {"password": "sai-mat-khau-123", "code": totp(sa, clock())}, page="/account/security").status_code == 302
    assert db(app).execute("SELECT mfa_enabled FROM users WHERE username='alice'").fetchone()[0] == 1   # sai mật khẩu: vẫn bật
    post(a, "/account/mfa/disable", {"password": PW, "code": totp(sa, clock())}, page="/account/security")
    row = db(app).execute("SELECT mfa_enabled, mfa_optout, totp_secret_enc FROM users WHERE username='alice'").fetchone()
    assert tuple(row) == (0, 1, None)
    a.post("/logout", data={"csrf_token": token(a, "/home")[0]})
    r = login_pw(a, "alice"); assert r.status_code == 302 and r.headers["Location"].endswith("/home")  # vào bằng mật khẩu
    assert "MFA của bạn đang TẮT" in page(a, "/home")
    assert "D7-MFA-DISABLED" in page(w["root"]["c"], "/admin/soc")
    r = a.get("/mfa/setup"); assert r.status_code == 200                                         # bật lại khi đang đăng nhập
    new = re.search(r"<code>([A-Z2-7]+)</code>", r.get_data(as_text=True)).group(1)
    clock.advance(31)
    assert "Mã khôi phục" in post(a, "/mfa/setup", {"code": totp(new, clock())}).get_data(as_text=True)
    assert tuple(db(app).execute("SELECT mfa_enabled, mfa_optout FROM users WHERE username='alice'").fetchone()) == (1, 0)
    assert post(gv, "/account/mfa/disable", {"password": PW, "code": "000000"}, page="/account/security").status_code == 403  # GV bắt buộc MFA


def test_TC29_doi_mat_khau_thu_hoi_phien_khac(ctx):
    app, clock = ctx; w = world(app, clock); a1, s = w["alice"]["c"], w["alice"]["secret"]
    a2 = app.test_client(); clock.advance(31); login_pw(a2); post(a2, "/login/mfa", {"mode": "totp", "code": totp(s, clock())}, page="/login/mfa")
    assert a2.get("/home").status_code == 200
    clock.advance(31)
    base = dict(current=PW, code=totp(s, clock()), new=NEW_PW, confirm=NEW_PW)
    assert post(a1, "/account/password", {**base, "current": "sai-mat-khau-123"}).status_code == 401
    assert post(a1, "/account/password", {**base, "new": "ngan", "confirm": "ngan"}).status_code == 400
    assert post(a1, "/account/password", {**base, "confirm": "khac-hoan-toan-1"}).status_code == 400
    assert post(a1, "/account/password", {**base, "new": PW, "confirm": PW}).status_code == 400   # trùng mật khẩu cũ
    assert post(a1, "/account/password", base).status_code == 302
    assert a1.get("/home").status_code == 200 and a2.get("/home").status_code == 302              # thiết bị kia bị đăng xuất
    clock.advance(31)
    assert login_pw(app.test_client(), "alice", PW).status_code == 401                            # mật khẩu cũ vô dụng
    assert login_pw(app.test_client(), "alice", NEW_PW).status_code == 302
    ch = db(app).execute("SELECT * FROM change_log WHERE action='password_changed'").fetchone()
    assert NEW_PW.encode() not in bytes(ch["changes_enc"]) and "mật khẩu" in ch["fields"]
    assert NEW_PW not in open(app.config["AUDIT_FILE"], encoding="utf-8").read()


def test_TC30_ghi_nhan_thiet_bi_va_dang_nhap_sai(ctx):
    app, clock = ctx; w = world(app, clock); a, s = w["alice"]["c"], w["alice"]["secret"]
    atk = app.test_client(); atk.environ_base["REMOTE_ADDR"] = "198.51.100.4"
    atk.environ_base["HTTP_USER_AGENT"] = "Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"
    login_pw(atk, "alice", "doan-mat-khau-sai-1")
    new = app.test_client(); new.environ_base["REMOTE_ADDR"] = "203.0.113.9"
    new.environ_base["HTTP_USER_AGENT"] = "Mozilla/5.0 (Linux; Android 14) Chrome/120.0 Mobile Safari/537.36"
    clock.advance(31); login_pw(new); post(new, "/login/mfa", {"mode": "totp", "code": totp(s, clock())}, page="/login/mfa")
    home = page(a, "/home")
    assert "thiết bị mới: Chrome/Android" in home and "IP mới: 203.0.113.9" in home
    h = page(a, "/history")
    assert "Đăng nhập sai mật khẩu" in h and "198.51.100.4" in h and "Firefox/Linux" in h        # kẻ dò mật khẩu bị ghi dấu vết
    assert "Chrome/Android" in page(a, "/account/security")
    ev = [r[0] for r in db(app).execute("SELECT event FROM audit_log")]
    assert "new_device_login" in ev and "new_ip_login" in ev


def test_TC31_doi_vai_tro_boi_quan_tri(ctx):
    app, clock = ctx; w = world(app, clock); root, a = w["root"]["c"], w["alice"]["c"]
    ida, idr = uid(app, "alice"), uid(app, "root")
    post(root, f"/admin/users/{idr}/role", {"role": "student"}, page="/admin/users")
    assert db(app).execute("SELECT role FROM users WHERE username='root'").fetchone()[0] == "admin"   # không tự hạ quyền
    assert post(a, f"/admin/users/{ida}/role", {"role": "admin"}, page="/home").status_code == 403    # sinh viên không tự nâng quyền
    post(root, f"/admin/users/{ida}/role", {"role": "lecturer"}, page="/admin/users")
    assert db(app).execute("SELECT role FROM users WHERE username='alice'").fetchone()[0] == "lecturer"
    assert a.get("/home").status_code == 302                                                    # phiên cũ bị thu hồi
    assert db(app).execute("SELECT fields FROM change_log WHERE action='role_changed'").fetchone()[0] == "Vai trò"
    assert "role_changed" in open(app.config["AUDIT_FILE"], encoding="utf-8").read()


def test_TC32_xem_loc_va_xuat_nhat_ky_he_thong(ctx):
    app, clock = ctx; w = world(app, clock); root, a = w["root"]["c"], w["alice"]["c"]
    login_pw(app.test_client(), "=1+1", "sai-mat-khau-123")
    html = page(root, "/admin/audit?user=alice")
    assert "Bật MFA" in html and "bob" not in html.split("<table>")[1]
    assert "Đăng nhập sai mật khẩu" in page(root, "/admin/audit?severity=Low")
    r = root.get("/admin/audit.csv?severity=Low")
    assert r.status_code == 200 and r.mimetype == "text/csv" and r.data.startswith(b"\xef\xbb\xbf")
    assert "'=1+1" in r.get_data(as_text=True) and ",=1+1," not in r.get_data(as_text=True)      # chống CSV injection
    assert a.get("/admin/audit").status_code == 403 and a.get("/admin/audit.csv").status_code == 403
    assert "admin_export_audit" in open(app.config["AUDIT_FILE"], encoding="utf-8").read()


def test_TC33_tu_tao_va_nap_khoa_env(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "environ", {})
    p = str(tmp_path / ".env")
    bootstrap_env(p)
    vals = dict(l.split("=", 1) for l in open(p).read().split())
    assert len(base64.b64decode(vals["MFA_MASTER_KEY"])) == 32 and len(base64.b64decode(vals["RECOVERY_PEPPER"])) == 32
    assert len(vals["SECRET_KEY"]) == 64
    before = open(p).read(); monkeypatch.setattr(os, "environ", {})
    bootstrap_env(p)
    assert open(p).read() == before and os.environ["MFA_MASTER_KEY"] == vals["MFA_MASTER_KEY"]   # không ghi đè khóa cũ
    k = sec.derive_key(base64.b64decode(vals["MFA_MASTER_KEY"]), "grades")
    assert k != sec.derive_key(base64.b64decode(vals["MFA_MASTER_KEY"]), "pii")                   # tách khóa theo mục đích
    blob = sec.encrypt_field(k, "grade:1", "8.5")
    assert sec.decrypt_field(k, "grade:1", blob) == "8.5"
    try:
        sec.decrypt_field(k, "grade:2", blob); assert False
    except ValueError:
        pass                                                                                    # AAD khác -> từ chối


def test_TC34_trang_loi_than_thien_va_nang_cap_csdl_cu(ctx, tmp_path):
    app, clock = ctx; w = world(app, clock); a = w["alice"]["c"]
    r = a.get("/documents/99999"); t = r.get_data(as_text=True)
    assert r.status_code == 404 and "Không tìm thấy" in t and "Traceback" not in t
    assert a.get("/admin/soc").status_code == 403 and "không có quyền" in a.get("/admin/users").get_data(as_text=True)
    # CSDL phiên bản cũ (không có cột mới, tài liệu lưu rõ) được nâng cấp và mã hóa tự động
    old = str(tmp_path / "old.db"); con = sqlite3.connect(old)
    con.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
        totp_secret_enc BLOB, mfa_enabled INTEGER NOT NULL DEFAULT 0, last_totp_step INTEGER, role TEXT NOT NULL DEFAULT 'student', created_at REAL NOT NULL);
        CREATE TABLE documents(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL, created_at REAL NOT NULL);
        INSERT INTO users(username,password_hash,created_at) VALUES('cu','x',1); INSERT INTO documents(owner_id,title,body,created_at) VALUES(1,'t','dữ liệu cũ dạng rõ',1);""")
    con.commit(); con.close()
    from app import create_app
    cfg = dict(app.config); cfg.update(DATABASE=old, AUDIT_FILE=str(tmp_path / "o.log"))
    create_app({k: cfg[k] for k in ("DATABASE", "AUDIT_FILE", "SECRET_KEY", "MFA_MASTER_KEY", "RECOVERY_PEPPER")})
    row = sqlite3.connect(old).execute("SELECT body, body_enc FROM documents").fetchone()
    assert row[0] == "" and b"d\xe1\xbb\xafli\xe1\xbb\x87u".decode("latin1") not in bytes(row[1]).decode("latin1")
    assert "dữ liệu cũ".encode() not in bytes(row[1])
