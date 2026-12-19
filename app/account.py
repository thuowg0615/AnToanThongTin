"""Nhóm 1: Quản lý thông tin cá nhân (mọi người dùng đã đăng nhập, chỉ trên tài khoản của chính mình).
- Xem thông tin tài khoản, trạng thái MFA, thiết bị đã đăng nhập.
- Đổi tên hiển thị.
- Đổi mật khẩu: phải nhập mật khẩu hiện tại (và mã TOTP mới nếu hệ thống đang bật 2 lớp);
  nhập sai được tính vào bộ đếm khóa tài khoản (5 lần sai khóa 15 phút)."""
import time

from flask import (Blueprint, flash, redirect, render_template, request,
                   session, url_for)

from .auth import (enc_key, get_user, issue_recovery_codes, login_required,
                   register_fail)
from .db import (count_unused_recovery_codes, get_db, list_devices, log_event,
                 update_password, update_profile)
from .extensions import limiter
from .security import (decrypt_secret, hash_password, hash_recovery,
                       verify_password, verify_totp)

bp = Blueprint("account", __name__, url_prefix="/profile")

MIN_PASSWORD = 10   # giống trang đăng ký


@bp.route("/")
@login_required
def index():
    user = get_user(session["uid"])
    return render_template(
        "profile.html", user=user, devices=list_devices(user["id"]),
        recovery_left=count_unused_recovery_codes(user["id"]), has_mfa=bool(user["mfa_enabled"]),
    )


@bp.route("/info", methods=["POST"])
@login_required
def update_info():
    user = get_user(session["uid"])
    name = request.form.get("display_name", "").strip()
    if len(name) > 100:
        flash("Tên hiển thị tối đa 100 ký tự.")
    else:
        update_profile(user["id"], name)
        log_event(user["id"], user["email"], "PROFILE_UPDATE")
        flash("Đã cập nhật thông tin.")
    return redirect(url_for("account.index"))


@bp.route("/password", methods=["POST"])
@login_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def change_password():
    """Đổi mật khẩu. Tài khoản đã đăng ký MFA: chỉ cần mã OTP HOẶC một mã khôi phục (không cần mật khẩu cũ).
    Tài khoản chưa có MFA: nhập mật khẩu hiện tại. Sai thì tính vào bộ đếm khóa."""
    user = get_user(session["uid"])
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    ok, step, row = False, None, None
    if user["mfa_enabled"] and user["totp_secret_enc"]:
        token = request.form.get("token", "").strip()
        code = request.form.get("code", "").strip()
        if token:
            secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
            step = verify_totp(secret, token, user["last_totp_step"], time.time())
            ok = step is not None
        if not ok and code:
            row = get_db().execute(
                "SELECT id FROM recovery_codes WHERE user_id=? AND code_hash=? AND used=0",
                (user["id"], hash_recovery(code))).fetchone()
            ok = row is not None
    else:
        ok = verify_password(user["password_hash"], request.form.get("current_password", ""))
    if not ok:
        if register_fail(user, "PASSWORD_CHANGE_FAIL"):
            session.clear()
            flash("Sai quá nhiều lần, tài khoản bị khóa tạm thời 15 phút.")
            return redirect(url_for("auth.login"))
        flash("Mã OTP, mã khôi phục hoặc mật khẩu hiện tại không đúng.")
        return redirect(url_for("account.index"))

    if len(new) < MIN_PASSWORD:
        flash(f"Mật khẩu mới tối thiểu {MIN_PASSWORD} ký tự.")
    elif new != confirm:
        flash("Mật khẩu mới và phần nhập lại không khớp.")
    elif verify_password(user["password_hash"], new):
        flash("Mật khẩu mới phải khác mật khẩu hiện tại.")
    else:
        db = get_db()
        if step is not None:      # mã OTP đã dùng: không dùng lại được
            db.execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
        if row is not None:       # mã khôi phục chỉ dùng một lần
            db.execute("UPDATE recovery_codes SET used=1 WHERE id=?", (row["id"],))
        update_password(user["id"], hash_password(new))
        log_event(user["id"], user["email"], "PASSWORD_CHANGED", "bằng mã khôi phục" if row is not None else "")
        flash("Đã đổi mật khẩu.")
        if row is not None:
            flash(f"Còn {count_unused_recovery_codes(user['id'])} mã khôi phục. Hãy cấp lại bộ mới nếu sắp hết.")
    return redirect(url_for("account.index"))


@bp.route("/force-change", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def force_change():
    """Bắt buộc đổi mật khẩu ngay sau khi đăng nhập bằng mật khẩu tạm do admin cấp."""
    user = get_user(session["uid"])
    if not user["must_change_password"]:
        return redirect(url_for("auth.dashboard"))
    if request.method == "POST":
        new = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        if user["temp_expires"] < int(time.time()):
            session.clear()
            flash("Mật khẩu tạm đã hết hạn. Vui lòng liên hệ quản trị viên để được cấp lại.")
            return redirect(url_for("auth.login"))
        if len(new) < MIN_PASSWORD:
            flash(f"Mật khẩu mới tối thiểu {MIN_PASSWORD} ký tự.")
        elif new != confirm:
            flash("Mật khẩu mới và phần nhập lại không khớp.")
        elif verify_password(user["password_hash"], new):
            flash("Mật khẩu mới phải khác mật khẩu tạm.")
        else:
            update_password(user["id"], hash_password(new))
            log_event(user["id"], user["email"], "PASSWORD_CHANGED", "đổi sau mật khẩu tạm")
            flash("Đã đổi mật khẩu.")
            return redirect(url_for("auth.dashboard"))
    return render_template("force_change.html")


@bp.route("/recovery-codes", methods=["POST"])
@login_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def regenerate_recovery():
    """Cấp lại bộ 8 mã khôi phục mới (mã cũ mất hiệu lực ngay).
    Phải chứng minh mình vẫn giữ thiết bị: mật khẩu hiện tại + mã TOTP mới."""
    user = get_user(session["uid"])
    if not user["mfa_enabled"] or not user["totp_secret_enc"]:
        flash("Bạn chưa đăng ký MFA nên chưa có mã khôi phục.")
        return redirect(url_for("account.index"))
    ok = verify_password(user["password_hash"], request.form.get("current_password", ""))
    step = None
    if ok:
        secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
        step = verify_totp(secret, request.form.get("token", ""), user["last_totp_step"], time.time())
        ok = step is not None
    if not ok:
        if register_fail(user, "RECOVERY_REGEN_FAIL"):
            session.clear()
            flash("Sai quá nhiều lần, tài khoản bị khóa tạm thời 15 phút.")
            return redirect(url_for("auth.login"))
        flash("Mật khẩu hoặc mã TOTP không đúng.")
        return redirect(url_for("account.index"))
    get_db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
    codes = issue_recovery_codes(user["id"])
    log_event(user["id"], user["email"], "RECOVERY_REGENERATED")
    return render_template("recovery_codes.html", codes=codes, regenerated=True)