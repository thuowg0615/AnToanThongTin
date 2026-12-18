"""Tạo dữ liệu DEMO cho cổng sinh viên: 4 tài khoản đã bật MFA + điểm, tài liệu, lịch sử thay đổi.

    python seed_demo.py --reset      # xóa dữ liệu cũ, tạo mới (lịch sử rải trong ~2 giờ trước)
    python seed_demo.py --attacks    # phát sinh sự kiện tấn công MỚI (để trang SOC có cảnh báo ngay lúc demo)

Chỉ dùng để học/demo. File demo_accounts.txt chứa bí mật TOTP của tài khoản demo: không đưa lên Git.
"""
import argparse
import os
import re
import sys
import time

import pyotp
import qrcode

from app.env import bootstrap_env

bootstrap_env()
from app import create_app, security as sec  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--reset", action="store_true")
ap.add_argument("--attacks", action="store_true")
args = ap.parse_args()

if args.reset:
    for f in (os.environ["DATABASE"], os.environ["AUDIT_FILE"]):
        if os.path.exists(f):
            os.remove(f)
app = create_app()
con_check = __import__("sqlite3").connect(app.config["DATABASE"])

WIN = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"
EDGE = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36 Edg/120.0"
LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"
IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 Version/17.2 Mobile Safari/604.1"


class Browser:
    def __init__(self, ip, ua):
        self.c = app.test_client()
        self.c.environ_base.update(REMOTE_ADDR=ip, HTTP_USER_AGENT=ua)

    def tok(self, path):
        html = self.c.get(path).get_data(as_text=True)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        return (m.group(1) if m else ""), html

    def post(self, path, data, page=None):
        return self.c.post(path, data={**data, "csrf_token": self.tok(page or path)[0]})

    def logout(self):
        self.post("/logout", {}, page="/home")


def secret_of(username):
    with app.app_context():
        import sqlite3
        con = sqlite3.connect(app.config["DATABASE"])
        uid, blob = con.execute("SELECT id, totp_secret_enc FROM users WHERE username=?", (username,)).fetchone()
        return sec.decrypt_secret(app.master_key, uid, blob)


if args.attacks:                                    # ---- sự kiện tấn công theo thời gian thực
    print("Phát sinh sự kiện tấn công (đồng hồ thật)...")
    spray = Browser("198.51.100.77", LINUX)
    for i in range(8):
        spray.post("/login", {"username": f"sinhvien{i:02d}", "password": "Mat-khau-pho-bien-1"})
    thief = Browser("203.0.113.60", LINUX)
    thief.post("/login", {"username": "sv02", "password": "SinhVien-Demo-2026!"})
    for _ in range(3):
        thief.post("/login/mfa", {"mode": "totp", "code": "123456"}, page="/login/mfa")
    brute = Browser("203.0.113.61", LINUX)          # dò một tên không tồn tại để KHÔNG khóa tài khoản demo thật
    for _ in range(6):
        brute.post("/login", {"username": "sinhvien99", "password": "doan-mat-khau-sai"})
    print("Xong. Mở /admin/soc: sẽ thấy D1 (password spraying), D2 (mật khẩu đúng nhưng sai MFA), D3 (tài khoản bị chặn do dò quá nhiều lần).")
    sys.exit(0)

if con_check.execute("SELECT COUNT(*) FROM users").fetchone()[0]:
    sys.exit("CSDL đã có dữ liệu. Chạy lại với --reset để tạo mới (sẽ xóa dữ liệu cũ).")

T = [time.time() - 2 * 3600]                         # lịch sử bắt đầu 2 giờ trước, kết thúc khoảng 1 giờ trước
app.clock = lambda: T[0]
PW_ADMIN, PW_GV, PW_SV = "Admin-He-Thong-2026!", "GiangVien-Demo-2026!", "SinhVien-Demo-2026!"
ACCOUNTS = [  # username, mật khẩu, vai trò, họ tên, mã, trình duyệt
    ("quantri", PW_ADMIN, "admin", "Phạm Quản Trị", "QT0001", Browser("10.0.0.2", EDGE)),
    ("gv01", PW_GV, "lecturer", "Trần Văn Giảng", "GV0001", Browser("10.0.0.7", LINUX)),
    ("sv01", PW_SV, "student", "Nguyễn Minh Anh", "21020001", Browser("14.162.10.21", WIN)),
    ("sv02", PW_SV, "student", "Lê Hoàng Nam", "21020002", Browser("27.72.99.5", IPHONE)),
]
B = {}
for user, pw, role, full, code, br in ACCOUNTS:
    br.post("/register", {"username": user, "password": pw, "full_name": full, "student_code": code,
                          "email": f"{user}@hust-demo.edu.vn"})
    if role != "student":                            # vai trò do quản trị gán (ở đây gán trực tiếp khi khởi tạo)
        con_check.execute("UPDATE users SET role=? WHERE username=?", (role, user))
        con_check.commit()
    B[user] = br
SECRETS = {}
for user, pw, role, full, code, br in ACCOUNTS:      # đăng nhập lần đầu + bật MFA
    T[0] += 40
    br.post("/login", {"username": user, "password": pw})
    sec_b32 = re.search(r"<code>([A-Z2-7]+)</code>", br.tok("/mfa/setup")[1]).group(1)
    br.post("/mfa/setup", {"code": pyotp.TOTP(sec_b32).at(T[0])})
    SECRETS[user] = sec_b32


def relogin(user, pw):
    T[0] += 35
    b = B[user]
    b.post("/login", {"username": user, "password": pw})
    b.post("/login/mfa", {"mode": "totp", "code": pyotp.TOTP(SECRETS[user]).at(T[0])}, page="/login/mfa")


sv1, sv2, gv, ad = B["sv01"], B["sv02"], B["gv01"], B["quantri"]
sid = {u: con_check.execute("SELECT id FROM users WHERE username=?", (u,)).fetchone()[0] for u in B}

# --- sinh viên cập nhật hồ sơ, thêm/sửa tài liệu
T[0] += 120
sv1.post("/profile", {"full_name": "Nguyễn Minh Anh", "email": "minhanh@hust-demo.edu.vn", "phone": "0912 345 678",
                      "address": "Số 1 Đại Cồ Việt, Hai Bà Trưng, Hà Nội"})
sv2.post("/profile", {"full_name": "Lê Hoàng Nam", "email": "nam.le@hust-demo.edu.vn", "phone": "0987 654 321",
                      "address": "Cầu Giấy, Hà Nội"})
T[0] += 300
r = sv1.post("/documents/new", {"title": "Ghi chú ôn thi An toàn thông tin", "category": "Học tập",
                                "body": "AES-GCM: không lặp nonce.\nRSA-OAEP bọc khóa phiên.\nTOTP: mã đổi mỗi 30 giây."})
doc1 = r.headers["Location"].rsplit("/", 1)[1]
sv1.post("/documents/new", {"title": "Mật khẩu Wi-Fi ký túc xá", "category": "Cá nhân", "body": "KTX-B7: matkhau-wifi-ktx-2026"})
sv2.post("/documents/new", {"title": "Kế hoạch đồ án", "category": "Học tập", "body": "Tuần 1: khảo sát. Tuần 2: thiết kế."})
T[0] += 400
sv1.post(f"/documents/{doc1}/edit", {"title": "Ghi chú ôn thi An toàn thông tin", "category": "Học tập",
         "body": "AES-GCM: không lặp nonce.\nRSA-OAEP bọc khóa phiên.\nTOTP: mã đổi mỗi 30 giây.\nPKCE: ràng buộc code với client."})

# --- giảng viên nhập điểm + tài liệu chung
T[0] += 600
relogin("gv01", PW_GV)
for term, rows in (("2025-2", [("IT3010", "Cấu trúc dữ liệu", 3, "8.0"), ("MI1111", "Giải tích I", 4, "6.5")]),
                   ("2026-1", [("IT4015", "An toàn thông tin", 3, "7.0"), ("IT3080", "Mạng máy tính", 3, "8.5")])):
    for code, name, cr, sc in rows:
        gv.post(f"/staff/students/{sid['sv01']}/grades", {"course_code": code, "course_name": name, "credits": cr,
                                                         "term": term, "score": sc})
for code, name, cr, sc in (("IT3010", "Cấu trúc dữ liệu", 3, "7.5"), ("IT4015", "An toàn thông tin", 3, "9.0")):
    gv.post(f"/staff/students/{sid['sv02']}/grades", {"course_code": code, "course_name": name, "credits": cr,
                                                     "term": "2026-1", "score": sc})
gv.post("/documents/new", {"title": "Đề cương môn An toàn thông tin", "category": "Học tập", "visibility": "course",
                           "body": "Chương 1: Tổng quan. Chương 2: Mã hóa và xác thực. Chương 3: Phòng thủ. Chương 4: Quản lý rủi ro."})
# điểm bị sửa: để quản trị phát hiện "ai đổi gì"
T[0] += 900
gid = con_check.execute("SELECT id FROM grades WHERE student_id=? AND course_code='IT4015'", (sid["sv01"],)).fetchone()[0]
gv.post(f"/staff/grades/{gid}/update", {"course_name": "An toàn thông tin", "credits": 3, "term": "2026-1", "score": "8.5"},
        page=f"/staff/students/{sid['sv01']}/grades")
gid2 = con_check.execute("SELECT id FROM grades WHERE student_id=? AND course_code='MI1111'", (sid["sv01"],)).fetchone()[0]
gv.post(f"/staff/grades/{gid2}/delete", {}, page=f"/staff/students/{sid['sv01']}/grades")

# --- dấu vết đăng nhập bất thường + thiết bị mới
T[0] += 600
atk = Browser("203.0.113.50", LINUX)
for _ in range(3):
    atk.post("/login", {"username": "sv01", "password": "doan-mat-khau-sai"})
phone = Browser("171.250.12.9", IPHONE)
B["sv01_phone"] = phone
T[0] += 40
phone.post("/login", {"username": "sv01", "password": PW_SV})
phone.post("/login/mfa", {"mode": "totp", "code": pyotp.TOTP(SECRETS["sv01"]).at(T[0])}, page="/login/mfa")
T[0] += 200
sv2.post("/documents/new", {"title": "Danh sách việc cần làm", "category": "Ghi chú", "body": "Nộp báo cáo MFA."})
for b in B.values():
    b.logout()

# --- xuất thông tin tài khoản demo
os.makedirs("demo_qr", exist_ok=True)
lines = ["TÀI KHOẢN DEMO (chỉ dùng để học; không đưa lên Git)", ""]
for user, pw, role, full, code, _ in ACCOUNTS:
    uri = sec.provisioning_uri(SECRETS[user], user, app.config["ISSUER"])
    qrcode.make(uri).save(f"demo_qr/{user}.png")
    lines += [f"{user:8} | vai trò {role:8} | mật khẩu {pw} | khóa TOTP {SECRETS[user]} | QR: demo_qr/{user}.png"]
open("demo_accounts.txt", "w", encoding="utf-8").write("\n".join(lines) + "\n")
print("\n".join(lines))
print("\nĐã tạo dữ liệu mẫu. Chạy `python run.py` rồi đăng nhập bằng các tài khoản trên.")
print("Quét demo_qr/<tên>.png bằng ứng dụng xác thực để lấy mã 6 số (mỗi tài khoản một mục riêng).")
print("Trước buổi demo SOC, chạy thêm: python seed_demo.py --attacks")
