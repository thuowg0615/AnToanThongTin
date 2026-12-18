"""Phần SOC (Chương 4.2): phân loại mức nghiêm trọng, quy tắc phát hiện, thống kê."""
from datetime import datetime, timezone

# Severity theo slide 44: Low / Medium / High / Critical (thêm Info cho sự kiện bình thường)
SEVERITY = {
    "register": "Info", "login_success": "Info", "logout": "Info", "document_created": "Info",
    "login_password_ok": "Info", "mfa_enrolled": "Info", "stepup_ok": "Info", "admin_view_soc": "Info",
    "login_password_fail": "Low", "mfa_fail": "Low", "mfa_enroll_fail": "Low",
    "recovery_regenerated": "Low", "recovery_regen_fail": "Low", "stepup_fail": "Low",
    "session_expired": "Low", "session_revoked": "Low",
    "login_blocked": "Medium", "mfa_blocked": "Medium", "reset_blocked": "Medium",
    "mfa_reset_fail": "Medium", "csrf_rejected": "Medium", "recovery_code_used": "Medium",
    "mfa_reset": "Medium", "new_ip_login": "Medium", "admin_action": "Medium",
    "admin_self_reset_denied": "High", "forbidden_admin": "High",
    # dữ liệu nghiệp vụ
    "profile_updated": "Low", "password_changed": "Medium", "password_change_fail": "Medium",
    "document_created": "Info", "document_updated": "Low", "document_deleted": "Medium",
    "grade_created": "Medium", "grade_updated": "Medium", "grade_deleted": "High",
    "mfa_disabled": "High", "mfa_disable_denied": "High", "mfa_disable_fail": "Medium",
    "login_without_mfa": "Medium", "new_device_login": "Medium", "login_blocked_locked": "Medium",
    "account_locked": "High", "account_unlocked": "Medium", "role_changed": "High",
    "forbidden_access": "High", "admin_view_user": "Info", "admin_view_changes": "Info",
    "admin_view_audit": "Info", "admin_export_audit": "Medium",
}

LABEL = {
    "register": "Đăng ký tài khoản", "login_success": "Đăng nhập thành công", "logout": "Đăng xuất",
    "login_password_ok": "Qua bước mật khẩu", "login_password_fail": "Đăng nhập sai mật khẩu",
    "mfa_fail": "Nhập sai mã MFA", "mfa_enrolled": "Bật MFA", "mfa_enroll_fail": "Xác nhận MFA thất bại",
    "login_blocked": "Bị chặn do thử quá nhiều lần", "mfa_blocked": "Bị chặn (MFA) do thử quá nhiều lần",
    "reset_blocked": "Đặt lại MFA bị chặn", "recovery_code_used": "Dùng mã khôi phục",
    "recovery_regenerated": "Tạo bộ mã khôi phục mới", "mfa_reset": "MFA bị đặt lại",
    "mfa_reset_fail": "Đặt lại MFA thất bại", "mfa_disabled": "Tắt MFA", "new_ip_login": "Đăng nhập từ IP mới",
    "new_device_login": "Đăng nhập từ thiết bị mới", "login_without_mfa": "Đăng nhập khi MFA đang tắt",
    "login_blocked_locked": "Đăng nhập vào tài khoản đã bị khóa", "session_expired": "Phiên hết hạn",
    "session_revoked": "Thu hồi phiên", "profile_updated": "Sửa hồ sơ", "password_changed": "Đổi mật khẩu",
    "password_change_fail": "Đổi mật khẩu thất bại", "document_created": "Thêm tài liệu",
    "document_updated": "Sửa tài liệu", "document_deleted": "Xóa tài liệu", "grade_created": "Thêm điểm",
    "grade_updated": "Sửa điểm", "grade_deleted": "Xóa điểm", "account_locked": "Khóa tài khoản",
    "account_unlocked": "Mở khóa tài khoản", "role_changed": "Đổi vai trò", "admin_action": "Thao tác quản trị",
    "stepup_ok": "Xác thực lại (step-up)", "stepup_fail": "Step-up thất bại", "csrf_rejected": "Yêu cầu giả mạo (CSRF) bị chặn",
    "forbidden_admin": "Truy cập khu quản trị trái phép", "forbidden_access": "Truy cập trái quyền",
    "admin_self_reset_denied": "Quản trị cố tự đặt lại MFA", "admin_view_user": "Quản trị xem hồ sơ người dùng",
    "admin_view_changes": "Quản trị xem nhật ký thay đổi", "admin_view_audit": "Quản trị xem nhật ký hệ thống",
    "admin_export_audit": "Quản trị xuất nhật ký", "admin_view_soc": "Quản trị xem SOC",
}


def label(event):
    return LABEL.get(event, event)


def events_of(sev):
    """Danh sách (include, exclude): sự kiện thuộc mức sev (Low gồm cả sự kiện chưa khai báo)."""
    inc = [e for e, v in SEVERITY.items() if v == sev]
    return inc, [e for e, v in SEVERITY.items() if v != "Low"] if sev == "Low" else None
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def severity(event):
    return SEVERITY.get(event, "Low")


def _iso(ts):
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")


def stats(conn, now, window=86400):
    rows = conn.execute("SELECT event, COUNT(*) c FROM audit_log WHERE ts>=? GROUP BY event",
                        (_iso(now - window),)).fetchall()
    return {r["event"]: r["c"] for r in rows}


def recent_events(conn, n=50):
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (n,)).fetchall()
    return [dict(r, severity=severity(r["event"])) for r in rows]


def detect(conn, now, chain=(True, None), window=900):
    """Các quy tắc phát hiện (detection rules). Trả về danh sách cảnh báo, High trước."""
    cut, alerts = _iso(now - window), []

    for r in conn.execute("""SELECT ip, COUNT(DISTINCT username) u, COUNT(*) c FROM login_attempts
            WHERE success=0 AND stage='password' AND ts>? GROUP BY ip HAVING u>=5""", (now - window,)):
        alerts.append(dict(rule="D1-SPRAY", severity="High", subject=r["ip"],
                           detail=f"{r['u']} tài khoản khác nhau bị thử sai mật khẩu ({r['c']} lần) từ cùng một IP: "
                                  "nghi password spraying / credential stuffing"))

    for r in conn.execute("""SELECT username, SUM(event='mfa_fail') f, SUM(event='login_password_ok') p
            FROM audit_log WHERE ts>=? AND username IS NOT NULL GROUP BY username
            HAVING f>=3 AND p>=1""", (cut,)):
        alerts.append(dict(rule="D2-PW-OK-MFA-FAIL", severity="High", subject=r["username"],
                           detail=f"Mật khẩu đúng nhưng nhập sai mã MFA {int(r['f'])} lần: nghi lộ mật khẩu, "
                                  "kích hoạt playbook IR (khóa, thu hồi phiên, đổi mật khẩu)"))

    for r in conn.execute("""SELECT username, COUNT(*) c FROM audit_log WHERE ts>=?
            AND event IN ('login_blocked','mfa_blocked','reset_blocked') GROUP BY username""", (cut,)):
        alerts.append(dict(rule="D3-LOCKOUT", severity="Medium", subject=r["username"],
                           detail=f"Tài khoản bị chặn do vượt giới hạn thử ({r['c']} yêu cầu bị từ chối)"))

    labels = {"recovery_code_used": "Dùng mã khôi phục để đăng nhập", "mfa_reset": "MFA bị đặt lại",
              "new_ip_login": "Đăng nhập từ IP chưa từng thấy"}
    for ev, text in labels.items():
        for r in conn.execute("SELECT username, COUNT(*) c FROM audit_log WHERE ts>=? AND event=? GROUP BY username",
                              (cut, ev)):
            alerts.append(dict(rule="D4-" + ev.upper(), severity="Medium", subject=r["username"],
                               detail=f"{text} ({r['c']} lần): xác minh với chủ tài khoản"))

    for r in conn.execute("""SELECT username, COUNT(*) c FROM audit_log WHERE ts>=?
            AND event IN ('admin_self_reset_denied','forbidden_admin','forbidden_access','mfa_disable_denied') GROUP BY username""", (cut,)):
        alerts.append(dict(rule="D5-PRIV-ABUSE", severity="High", subject=r["username"],
                           detail=f"{r['c']} lần cố thực hiện thao tác quản trị trái phép"))

    for r in conn.execute("""SELECT username, COUNT(*) c FROM audit_log WHERE ts>=? AND event='mfa_disabled'
            GROUP BY username""", (cut,)):
        alerts.append(dict(rule="D7-MFA-DISABLED", severity="High", subject=r["username"],
                           detail="Người dùng tắt MFA: tài khoản chỉ còn mật khẩu; liên hệ để xác minh và nhắc bật lại"))

    for r in conn.execute("""SELECT username, COUNT(*) c FROM audit_log WHERE ts>=?
            AND event IN ('grade_created','grade_updated','grade_deleted') GROUP BY username HAVING c>=5""", (cut,)):
        alerts.append(dict(rule="D8-BULK-GRADE-CHANGE", severity="Medium", subject=r["username"],
                           detail=f"{r['c']} thay đổi điểm trong 15 phút: kiểm tra nhật ký thay đổi (nguy cơ người trong cuộc / gian lận điểm)"))

    if not chain[0]:
        alerts.append(dict(rule="D6-LOG-TAMPER", severity="Critical",
                           subject=chain[1] if isinstance(chain[1], str) else f"audit_log #{chain[1]}",
                           detail="Chuỗi băm nhật ký bị đứt: nhật ký có thể đã bị sửa/xóa. "
                                  "Giữ nguyên bằng chứng, điều tra truy cập CSDL"))
    alerts.sort(key=lambda a: ORDER[a["severity"]])
    return alerts
