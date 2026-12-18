# Cổng Sinh viên bảo vệ bằng xác thực đa yếu tố (MFA)

Đề tài 11: *Triển khai xác thực đa yếu tố cho ứng dụng Web* (bám Chương 2.2 và 4.2).
Hệ thống mô phỏng cổng sinh viên: **xem điểm, tài liệu, hồ sơ**, có hai phía người dùng và quản trị. Dữ liệu nhạy cảm được mã hóa trong CSDL và mọi thay đổi đều có dấu vết để quản trị kiểm tra.

## Chạy nhanh (Windows / macOS / Linux)
```bash
python -m venv venv
venv\Scripts\activate            # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python seed_demo.py --reset      # tạo 4 tài khoản demo + điểm + tài liệu + lịch sử thay đổi
python run.py                    # mở http://127.0.0.1:5000
```
Lần chạy đầu tự tạo file `.env` (khóa ngẫu nhiên). **Giữ file này**: mất file = không giải mã được dữ liệu đã lưu.
Thông tin đăng nhập demo nằm ở `demo_accounts.txt`; quét `demo_qr/<tên>.png` bằng Google/Microsoft Authenticator.

| Tài khoản | Vai trò | Mật khẩu |
|---|---|---|
| `sv01`, `sv02` | sinh viên | `SinhVien-Demo-2026!` |
| `gv01` | giảng viên | `GiangVien-Demo-2026!` |
| `quantri` | quản trị | `Admin-He-Thong-2026!` |

## Kịch bản demo hai tài khoản (sinh viên và quản trị)
1. Cửa sổ 1 (`sv01`): đổi số điện thoại ở **Hồ sơ**, thêm/sửa/xóa một **Tài liệu**, xem **Điểm**.
2. Cửa sổ ẩn danh (`gv01`): **Quản lý điểm** → sửa điểm của `sv01`.
3. Cửa sổ 3 (`quantri`): **Thay đổi dữ liệu** thấy từng thay đổi *ai, lúc nào, từ đâu (IP, thiết bị), giá trị cũ → mới*; **Người dùng → Chi tiết** xem hồ sơ, thiết bị, lịch sử đăng nhập, khóa/mở khóa tài khoản, đổi vai trò.
4. Quay lại `sv01`: mục **Lịch sử** thấy điểm bị `gv01` đổi và các lần đăng nhập sai vào tài khoản của mình.
5. Trước phần SOC: `python seed_demo.py --attacks` rồi mở **SOC** (cảnh báo D1–D8, chuỗi băm nhật ký).

## Tính năng theo 5 nhóm
1. **Quản lý tài khoản:** đăng ký, đăng nhập/xuất, hồ sơ (email/điện thoại/địa chỉ mã hóa), đổi mật khẩu, khóa/mở khóa và đổi vai trò (quản trị).
2. **MFA:** đăng ký TOTP + QR, 10 mã khôi phục dùng một lần, đặt lại MFA, tắt/bật lại MFA (chỉ sinh viên), step-up cho quản trị.
3. **Bảo mật:** Argon2id, AES-256-GCM (khóa tách theo mục đích bằng HKDF), giới hạn thử, chống dùng lại mã TOTP, CSRF, phiên kiểm tra phía máy chủ.
4. **Nhật ký:** lịch sử đăng nhập, đăng nhập sai, ghi nhận thiết bị/IP mới, nhật ký thay đổi dữ liệu (cũ → mới, có chuỗi băm), nhật ký hệ thống có lọc và xuất CSV.
5. **Tài liệu và điểm:** thêm/xem/sửa/xóa tài liệu (nội dung mã hóa, chống truy cập chéo), giảng viên nhập/sửa/xóa điểm, sinh viên chỉ xem điểm của mình.

## Phân quyền
| | Sinh viên | Giảng viên | Quản trị |
|---|---|---|---|
| Xem điểm / tài liệu riêng | của mình | của mình | của mình |
| Nhập/sửa điểm | không | có | có |
| Đăng tài liệu chung cho cả lớp | không | có | có |
| Tắt MFA | có (bị ghi mức High) | không | không |
| SOC, nhật ký, quản lý người dùng | không | không | có (cần step-up TOTP 5 phút) |
| Hạn phiên rảnh | 30 phút | 20 phút | 10 phút |

## Kiểm thử
```bash
python -m pytest tests -v        # 34 ca: TC01–TC34
python attack_sim.py             # 8 kịch bản tấn công mô phỏng → docs/attack_simulation.md
```

## Cấu trúc
| File | Vai trò |
|---|---|
| `app/__init__.py` | Lõi: tài khoản, MFA, phiên, giới hạn thử, audit log, nhật ký thay đổi |
| `app/portal.py` | Hồ sơ, bảo mật, lịch sử, điểm, tài liệu |
| `app/portal_admin.py` | SOC, quản lý người dùng, nhật ký thay đổi/hệ thống, xuất CSV |
| `app/security.py`, `app/chain.py`, `app/soc.py`, `app/util.py`, `app/env.py` | Mật mã, chuỗi băm, luật phát hiện, tiện ích, tự tạo khóa |
| `seed_demo.py`, `create_test_user.py`, `attack_sim.py` | Dữ liệu demo, tạo tài khoản lẻ, mô phỏng tấn công |
| `tests/` | 34 ca kiểm thử tự động |

## Giới hạn (nên nêu khi bảo vệ)
Chưa có passkey/FIDO2 (TOTP vẫn bị phishing relay); khóa chủ nằm trong `.env` thay vì KMS/HSM; chưa gửi email thông báo; SQLite phù hợp một máy chủ; quản trị xem được nội dung qua nhật ký thay đổi (đã tự ghi lại mỗi lần xem, thực tế nên cần lý do truy cập). Cần HTTPS và `COOKIE_SECURE=1` khi triển khai thật.
