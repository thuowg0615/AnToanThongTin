# Kết quả tấn công mô phỏng

Tổng: 8/8 kịch bản bị chặn/phát hiện.

| Kịch bản | Hành động tấn công | Kết quả | Đánh giá |
|---|---|---|---|
| S1 Brute-force mã TOTP | 7 mã đoán liên tiếp | HTTP [401, 401, 401, 401, 401, 429, 429]: khóa sau 5 lần | Chặn được |
| S1b Mã đúng khi đang bị khóa | nhập mã TOTP ĐÚNG sau khi bị khóa | HTTP 429 | Chặn được |
| S2 Replay mã TOTP đã dùng | chép lại mã vừa đăng nhập thành công | HTTP 401 | Chặn được |
| S3 Dùng lại cookie phiên đã đăng xuất | cookie bị đánh cắp được phát lại | HTTP 302 (chuyển về đăng nhập) | Chặn được |
| S4 Password spraying | 1 IP thử 8 tài khoản | SOC cảnh báo D1-SPRAY (High) | Chặn được |
| S5 Lộ mật khẩu, thiếu yếu tố thứ hai | mật khẩu đúng + 3 mã sai | SOC cảnh báo D2 (High) | Chặn được |
| S6 CSRF | POST không có token | HTTP 400 | Chặn được |
| S7 Sửa nhật ký để che dấu vết | đổi một dòng mfa_fail thành login_success | SOC cảnh báo D6 (Critical) | Chặn được |
