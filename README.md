# Ứng dụng Web xác thực đa yếu tố (mật khẩu + TOTP)

Flask + SQLite. Đăng nhập 2 lớp: mật khẩu (argon2id) rồi mã TOTP 6 số (Google Authenticator / Authy).

## Chạy thử
```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env     # rồi điền SECRET_KEY và MFA_ENC_KEY
python run.py            # http://127.0.0.1:5000
python -m pytest -v      # chạy 10 ca kiểm thử
```
Tạo khóa: `python -c "import secrets; print(secrets.token_hex(32))"`

## Luồng đăng nhập
1. `/login`: kiểm tra mật khẩu. Nếu đã bật MFA, chỉ đặt trạng thái "chờ MFA" (chưa phải đã đăng nhập).
2. `/login/mfa`: nhập mã TOTP. Đúng mới cấp session đầy đủ (session được tạo mới).
3. Mất thiết bị: `/login/recovery` dùng mã khôi phục (1 lần/mã), sau đó bắt buộc đặt lại MFA.

## Biện pháp bảo vệ
| Biện pháp | Cách làm |
|---|---|
| Băm mật khẩu | argon2id (`argon2-cffi`) |
| Bảo vệ bí mật TOTP | mã hóa AES-256-GCM, khóa trong biến môi trường |
| Chống dùng lại mã | lưu `last_totp_step`, từ chối step đã dùng |
| Giới hạn số lần thử | Flask-Limiter theo IP + khóa tài khoản 15 phút sau 5 lần sai |
| Ghi nhật ký | bảng `login_logs` (PASSWORD_FAIL, TOTP_FAIL, LOCKED, ...) |
| Khác | CSRF token, cookie HttpOnly/SameSite=Strict, CSP, thông báo lỗi chung chung |

## Ca kiểm thử (`tests/test_auth.py`)
| # | Ca | Kết quả |
|---|---|---|
| 1 | Mật khẩu + TOTP đúng | Đăng nhập được |
| 2 | TOTP sai | Từ chối, ghi log |
| 3 | TOTP hết hạn | Từ chối |
| 4 | Dùng lại TOTP (replay) | Từ chối |
| 5 | Sai mật khẩu | Từ chối, tăng bộ đếm |
| 6 | Sai 5 lần | Khóa tạm, đúng mật khẩu cũng bị chặn |
| 7 | Mã khôi phục | Vào được, buộc đặt lại MFA |
| 8 | Dùng lại mã khôi phục | Từ chối |
| 9 | Truy cập trang bảo vệ mới qua bước 1 | Bị chuyển về login |
| 10 | Secret trong DB | Đã mã hóa, không phải plaintext |
