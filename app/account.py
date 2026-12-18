
import time

from flask import (Blueprint, flash, redirect, render_template, request,
                   session, url_for)

from .auth import enc_key, get_user, login_required, needs_totp, register_fail
from .db import (count_unused_recovery_codes, get_db, list_devices, log_event,
                 update_password, update_profile)
from .extensions import limiter
from .security import (decrypt_secret, hash_password, verify_password,
                       verify_totp)

bp = Blueprint("account", __name__, url_prefix="/profile")

MIN_PASSWORD = 10   # giống trang đăng ký


@bp.route("/")
@login_required
def index():
    user = get_user(session["uid"])
    return render_template(
        "profile.html", user=user, devices=list_devices(user["id"]),
        recovery_left=count_unused_recovery_codes(user["id"]), use_totp=needs_totp(user),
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
    user = get_user(session["uid"])
    current = request.form.get("current_password", "")
    new = request.form.get("new_password", "")
    confirm = request.form.get("confirm_password", "")

    # 1) Xác thực lại: mật khẩu hiện tại (+ TOTP mới nếu đang bật 2 lớp). Sai thì tính vào bộ đếm khóa.
    ok = verify_password(user["password_hash"], current)
    step = None
    if ok and needs_totp(user):
        secret = decrypt_secret(enc_key(), user["totp_secret_enc"])
        step = verify_totp(secret, request.form.get("token", ""), user["last_totp_step"], time.time())
        ok = step is not None
    if not ok:
        if register_fail(user, "PASSWORD_CHANGE_FAIL"):
            session.clear()
            flash("Sai quá nhiều lần, tài khoản bị khóa tạm thời 15 phút.")
            return redirect(url_for("auth.login"))
        flash("Mật khẩu hiện tại hoặc mã xác thực không đúng.")
        return redirect(url_for("account.index"))

    # 2) Kiểm tra mật khẩu mới
    if len(new) < MIN_PASSWORD:
        flash(f"Mật khẩu mới tối thiểu {MIN_PASSWORD} ký tự.")
    elif new != confirm:
        flash("Mật khẩu mới và phần nhập lại không khớp.")
    elif new == current:
        flash("Mật khẩu mới phải khác mật khẩu hiện tại.")
    else:
        if step is not None:   # đánh dấu mã TOTP đã dùng (chống dùng lại)
            get_db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, user["id"]))
        update_password(user["id"], hash_password(new))
        log_event(user["id"], user["email"], "PASSWORD_CHANGED")
        flash("Đã đổi mật khẩu.")
    return redirect(url_for("account.index"))