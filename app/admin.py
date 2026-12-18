
import time

from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   session, url_for)

from .auth import admin_required, confirm_identity, get_user, login_required, needs_totp
from .db import (count_unused_recovery_codes, delete_user, list_devices, list_logs,
                 list_users, log_event, mfa_required, set_active, set_mfa_required,
                 set_role)
from .extensions import limiter

bp = Blueprint("admin", __name__, url_prefix="/admin")


def _log(event, target, detail=""):
    me = get_user(session["uid"])
    log_event(me["id"], me["email"], event, f"target={target['id']}:{target['email']} {detail}".strip())


def _target_or_404(user_id):
    target = get_user(user_id)
    if target is None:
        abort(404)
    return target


def _is_self(target):
    if target["id"] == session["uid"]:
        flash("Không thể thực hiện thao tác này trên chính tài khoản đang đăng nhập.")
        return True
    return False


@bp.route("/users")
@admin_required
def users():
    return render_template("admin_users.html", users=list_users(), me=session["uid"], now=int(time.time()),
                           mfa_on=mfa_required())


@bp.route("/users/<int:user_id>")
@admin_required
def user_detail(user_id):
    target = _target_or_404(user_id)
    return render_template(
        "admin_user_detail.html", t=target, devices=list_devices(user_id),
        logs=list_logs(user_id=user_id, limit=20),
        recovery_left=count_unused_recovery_codes(user_id), me=session["uid"],
    )


@bp.route("/users/<int:user_id>/status", methods=["POST"])
@admin_required
def status(user_id):
    target = _target_or_404(user_id)
    if not _is_self(target):
        active = request.form.get("active") == "1"
        set_active(user_id, active)  # mở chặn cũng xóa khóa tạm do sai nhiều lần
        _log("ADMIN_UNBLOCK" if active else "ADMIN_BLOCK", target)
        flash(f"Đã {'mở chặn' if active else 'chặn'} {target['email']}.")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def role(user_id):
    target = _target_or_404(user_id)
    new_role = request.form.get("role", "")
    if new_role not in ("user", "admin"):
        abort(400)
    if not _is_self(target):
        set_role(user_id, new_role)
        _log("ADMIN_SET_ROLE", target, f"{target['role']}->{new_role}")
        flash(f"Đã đổi role của {target['email']} thành {new_role}.")
    return redirect(url_for("admin.users"))


@bp.route("/security/mfa", methods=["POST"])
@admin_required
def mfa_toggle():
    """Bật/tắt xác thực 2 lớp (mật khẩu + TOTP) cho TẤT CẢ tài khoản."""
    enable = request.form.get("enabled") == "1"
    set_mfa_required(enable)
    me = get_user(session["uid"])
    log_event(me["id"], me["email"], "ADMIN_MFA_ON" if enable else "ADMIN_MFA_OFF")
    if enable:
        flash("Đã BẬT xác thực 2 lớp cho tất cả tài khoản. Tài khoản chưa đăng ký TOTP sẽ bị buộc đăng ký.")
    else:
        flash("Đã TẮT xác thực 2 lớp: tất cả tài khoản chỉ cần mật khẩu.")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>/delete", methods=["GET", "POST"])
@admin_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def delete(user_id):
    target = _target_or_404(user_id)
    if _is_self(target):
        return redirect(url_for("admin.users"))
    me = get_user(session["uid"])
    if request.method == "POST":
        ok, locked = confirm_identity(me)
        if locked:
            session.clear()
            flash("Sai quá nhiều lần, tài khoản bị khóa tạm thời.")
            return redirect(url_for("auth.login"))
        if ok:
            delete_user(user_id)
            _log("ADMIN_DELETE_USER", target)
            flash(f"Đã xóa tài khoản {target['email']}.")
            return redirect(url_for("admin.users"))
        flash("Xác thực không đúng, tài khoản chưa bị xóa.")
    return render_template("admin_delete.html", t=target, me=me, use_totp=needs_totp(me))


@bp.route("/logs")
@login_required
def audit_logs():
    """Nhật ký hoạt động (bảng login_logs), 200 sự kiện mới nhất.
    Admin: toàn hệ thống. User: chỉ các sự kiện do chính mình thực hiện."""
    me = get_user(session["uid"])
    is_admin = me["role"] == "admin"
    logs = list_logs(limit=200) if is_admin else list_logs(user_id=me["id"], limit=200)
    return render_template("admin_logs.html", logs=logs, is_admin=is_admin)