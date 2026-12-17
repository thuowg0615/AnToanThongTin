# Ứng dụng Web xác thực đa yếu tố (mật khẩu + TOTP)

Flask + SQLite. Đăng nhập 2 lớp: mật khẩu (argon2id) rồi mã TOTP 6 số (Google Authenticator / Authy).

## Chạy thử
```bash
py -3.14 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
cp .env.example .env     # rồi điền SECRET_KEY và MFA_ENC_KEY
python -c "import secrets; print(secrets.token_hex(32))" #chạy 2 lần
python run.py            # http://127.0.0.1:5000
python -m pytest -v      # chạy 26 ca kiểm thử
```
Tạo khóa: `python -c "import secrets; print(secrets.token_hex(32))"`

## Phân quyền và trang chủ
Tài khoản **đăng ký đầu tiên** của hệ thống tự động là `admin`; các tài khoản sau là `user`.
DB cũ chưa có admin thì chạy: `python make_admin.py email@example.com`.

| Sau khi đăng nhập, trang chủ `/dashboard` có | Admin | User |
|---|---|---|
| Quản lý tài khoản (`/admin/users`) | Có | Không (403) |
| Quản lý tài liệu (`/documents/`) | Có, thấy tài liệu của mọi người | Có, chỉ tài liệu của mình |

Trang chủ chỉ có lời chào và các nút chức năng. Các trang con (Quản lý tài khoản, Quản lý tài liệu) chỉ có
liên kết "Trang chủ" ở đầu trang.

**Quản lý tài khoản (admin):** xem danh sách và chi tiết (thiết bị, nhật ký gần đây), chặn/mở chặn, xóa
(xác thực lại bằng TOTP hoặc mật khẩu), đổi role. Mục **Bảo mật tài khoản** có 1 nút **bật/tắt xác thực
2 lớp (mật khẩu + TOTP) cho TẤT CẢ tài khoản** (cài đặt toàn hệ thống, lưu ở bảng `settings`).
Mặc định là BẬT. Khi bật, tài khoản chưa đăng ký TOTP bị buộc đăng ký ở lần truy cập kế tiếp
(kể cả phiên đang mở); khi tắt, mọi tài khoản chỉ cần mật khẩu (bí mật TOTP đã đăng ký vẫn được giữ).

Ràng buộc an toàn: admin không tự chặn/xóa/đổi role của chính mình; role và trạng thái
được đọc từ DB mỗi request nên chặn, xóa hoặc đổi role có hiệu lực ngay (phiên đang mở bị vô hiệu);
mọi thao tác admin ghi nhật ký (`ADMIN_BLOCK`, `ADMIN_UNBLOCK`, `ADMIN_SET_ROLE`,
`ADMIN_MFA_ON`, `ADMIN_MFA_OFF`, `ADMIN_DELETE_USER`, `ADMIN_DENIED`).

## Luồng đăng nhập
1. `/login`: kiểm tra mật khẩu. Khi 2 lớp đang bật và tài khoản đã có TOTP, chỉ đặt trạng thái "chờ MFA" (chưa phải đã đăng nhập); khi 2 lớp đang tắt thì vào thẳng trang chủ.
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

Các ca 11–26 (`tests/test_admin.py`):

| # | Ca | Kết quả |
|---|---|---|
| 11 | Tài khoản đầu tiên / các tài khoản sau | admin / user |
| 12 | Trang chủ theo role | Admin thấy 2 chức năng, user chỉ thấy Quản lý tài liệu |
| 13 | User vào trang admin | 403 và ghi log `ADMIN_DENIED` |
| 14 | Admin xem danh sách, chi tiết tài khoản | 200; id không tồn tại: 404 |
| 15 | Admin chặn / mở chặn | Phiên đang mở bị đăng xuất, không đăng nhập được; mở chặn thì vào lại |
| 16 | Admin đổi role | Có hiệu lực ngay, không cần đăng nhập lại |
| 17 | Admin tự chặn/xóa/hạ quyền chính mình | Bị từ chối |
| 18 | Xóa tài khoản | Sai mật khẩu thì không xóa; đúng thì xóa kèm tài liệu, giữ nhật ký, phiên cũ vô hiệu |
| 19 | 2 lớp đang bật, tài khoản chưa có TOTP | Bị buộc đăng ký TOTP |
| 20 | Admin tắt/bật 2 lớp toàn hệ thống | Tắt: chỉ cần mật khẩu; bật lại: đòi TOTP; nút đổi theo trạng thái |
| 20b | User bấm nút bật/tắt 2 lớp | 403; trang admin không còn nút đổi xác thực theo từng tài khoản |
| 20c | Admin bật 2 lớp khi phiên đang mở | Phiên chưa có TOTP bị chuyển sang trang đăng ký TOTP |
| 21 | Role không hợp lệ; route đổi xác thực theo từng tài khoản | 400; 404 (đã bỏ) |
| 22 | User thêm, sửa, xóa tài liệu | Xóa phải xác thực lại |
| 23 | Truy cập chéo tài liệu | User bị 404; admin xem/sửa/xóa được |
| 24 | Nội dung tài liệu chứa HTML/JS | Được escape (chống XSS) |
