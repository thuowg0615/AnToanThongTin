"""Tạo nhanh một tài khoản kiểm thử ĐÃ BẬT MFA (chỉ dùng để demo/test, không dùng cho hệ thống thật).

Dùng:
    python create_test_user.py                       # tạo sinhvien01
    python create_test_user.py --user an --password "Mat-khau-Dai-2026!"
    python create_test_user.py --user quantri --role admin    # tài khoản quản trị (xem SOC)
    python create_test_user.py --reset                # xóa tài khoản cũ cùng tên rồi tạo lại

Script dùng cùng file .env và CSDL (portal.db) với `python run.py`.
Để có sẵn cả bộ 4 tài khoản + dữ liệu mẫu, dùng `python seed_demo.py --reset`.
"""
import argparse
import sqlite3
import sys
import time

import pyotp
import qrcode

from app.env import bootstrap_env

bootstrap_env()
from app import create_app  # noqa: E402
from app import security as sec  # noqa: E402

p = argparse.ArgumentParser()
p.add_argument("--user", default="sinhvien01")
p.add_argument("--password", default="Test-Mat-Khau-2026!")
p.add_argument("--role", choices=["student", "lecturer", "admin"], default="student")
p.add_argument("--reset", action="store_true", help="xóa tài khoản cũ cùng tên rồi tạo lại")
a = p.parse_args()

username = a.user.strip().lower()
errs = sec.validate_password(a.password, username)
if errs or not username.isalnum() or not 3 <= len(username) <= 32:
    sys.exit("Lỗi: " + " ".join(errs or ["Tên đăng nhập 3–32 ký tự chữ/số."]))

app = create_app()
con = sqlite3.connect(app.config["DATABASE"])
con.row_factory = sqlite3.Row

old = con.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
if old:
    if not a.reset:
        sys.exit(f"Tài khoản '{username}' đã tồn tại. Thêm --reset để tạo lại, hoặc đổi --user.")
    con.execute("DELETE FROM recovery_codes WHERE user_id=?", (old["id"],))
    con.execute("DELETE FROM documents WHERE owner_id=?", (old["id"],))
    con.execute("DELETE FROM login_attempts WHERE username=?", (username,))
    con.execute("DELETE FROM users WHERE id=?", (old["id"],))

cur = con.execute("INSERT INTO users(username,password_hash,created_at,role,full_name,student_code) VALUES(?,?,?,?,?,?)",
                  (username, sec.hash_password(a.password), time.time(), a.role, username.title(), "SV" + username.upper()))
uid = cur.lastrowid
secret = sec.new_totp_secret()
con.execute("UPDATE users SET totp_secret_enc=?, mfa_enabled=1 WHERE id=?",
            (sec.encrypt_secret(app.master_key, uid, secret), uid))
codes = sec.new_recovery_codes()
con.executemany("INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)",
                [(uid, sec.hash_recovery(app.pepper, c)) for c in codes])
con.commit()

uri = sec.provisioning_uri(secret, username, app.config["ISSUER"])
qrcode.make(uri).save("test_user_qr.png")
totp = pyotp.TOTP(secret)

print("=" * 60)
print(f" Tên đăng nhập : {username}")
print(f" Vai trò       : {a.role}")
print(f" Mật khẩu      : {a.password}")
print(f" Khóa TOTP     : {secret}")
print(f" Mã hiện tại   : {totp.now()}  (đổi mỗi 30 giây, chỉ để thử nhanh)")
print(" Mã QR đã lưu  : test_user_qr.png  (mở ra và quét bằng Google Authenticator)")
print("-" * 60)
print(" 10 mã khôi phục (mỗi mã dùng 1 lần):")
for c in codes:
    print("   ", c)
print("=" * 60)
print("Đăng nhập tại http://127.0.0.1:5000 bằng tên đăng nhập + mật khẩu ở trên.")
