"""Nhóm 1 (phía admin): Quản lý tài khoản — xem, chặn/mở chặn, xóa, đổi role,
bật/tắt xác thực 2 lớp (mật khẩu + TOTP) cho toàn hệ thống.

Mọi route yêu cầu role admin (đọc từ DB mỗi request). Admin không được tự chặn/xóa/hạ quyền
của chính mình để tránh tự khóa hệ thống. Mọi thao tác đều ghi nhật ký
(ADMIN_*), thao tác xóa tài khoản yêu cầu xác thực lại.

Riêng trang Nhật ký hoạt động (/admin/logs) mở cho mọi người dùng đã đăng nhập:
admin xem toàn hệ thống, user chỉ xem hoạt động của chính mình."""
import secrets
import sqlite3
import time

from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   session, url_for)

from .auth import admin_required, confirm_identity, get_user, login_required, needs_totp
from .db import (count_unused_recovery_codes, delete_user, get_db, list_devices, list_logs,
                 list_users, log_event, mfa_required, reset_mfa, set_active,
                 set_mfa_required, set_role, set_temp_password)
from .extensions import limiter
from .security import hash_password

bp = Blueprint("admin", __name__, url_prefix="/admin")

TEMP_TTL = 24 * 3600   # mật khẩu tạm có hiệu lực 24 giờ
_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"   # bỏ ký tự dễ nhầm (0/O, 1/l/I)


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


@bp.route("/users/new", methods=["GET", "POST"])
@admin_required
@limiter.limit("20 per 15 minutes", methods=["POST"])
def new_user():
    """Admin tạo tài khoản mới, KHÔNG cần xác thực 2 lớp để tạo. Tài khoản mới chưa có TOTP:
    khi chính người đó đăng nhập, hệ thống vẫn bắt đăng ký và dùng xác thực 2 lớp như mọi tài khoản."""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        name = request.form.get("display_name", "").strip()
        role = request.form.get("role", "user")
        pw = request.form.get("password", "")
        if "@" not in email or len(email) > 254:
            flash("Email không hợp lệ.")
        elif role not in ("user", "admin"):
            flash("Role không hợp lệ.")
        elif len(pw) < 10:
            flash("Mật khẩu ban đầu tối thiểu 10 ký tự.")
        elif len(name) > 100:
            flash("Tên hiển thị tối đa 100 ký tự.")
        else:
            try:
                get_db().execute(
                    "INSERT INTO users(email, password_hash, display_name, role, created_at) VALUES (?,?,?,?,?)",
                    (email, hash_password(pw), name or None, role, int(time.time())))
            except sqlite3.IntegrityError:
                flash("Email đã được đăng ký.")
            else:
                new = get_db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                _log("ADMIN_CREATE_USER", new, f"role={role}")
                flash(f"Đã tạo tài khoản {email}. Người này vẫn phải đăng ký và dùng xác thực 2 lớp ở lần đăng nhập đầu tiên.")
                return redirect(url_for("admin.users"))
    return render_template("admin_user_new.html")


@bp.route("/users/<int:user_id>/reset-mfa", methods=["GET", "POST"])
@admin_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def reset_user_mfa(user_id):
    """Cứu hộ khi người dùng mất cả thiết bị lẫn mã khôi phục: xóa secret + mã khôi phục của họ.
    Cần admin xác thực lại; lần đăng nhập sau người đó phải đăng ký MFA mới."""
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
            reset_mfa(user_id)
            _log("ADMIN_RESET_MFA", target)
            flash(f"Đã đặt lại MFA của {target['email']}. Người này phải đăng ký MFA mới khi đăng nhập.")
            return redirect(url_for("admin.users"))
        flash("Xác thực không đúng, chưa đặt lại MFA.")
    return render_template("admin_reset_mfa.html", t=target, use_totp=needs_totp(me))


@bp.route("/users/<int:user_id>/temp-password", methods=["GET", "POST"])
@admin_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def temp_password(user_id):
    """Cấp mật khẩu tạm cho người dùng quên mật khẩu / mất thiết bị. Admin xác thực lại; hệ thống TỰ SINH mật
    khẩu ngẫu nhiên và chỉ hiện một lần cho admin. Người dùng phải đổi ngay khi đăng nhập; hết hạn sau 24 giờ.
    Tùy chọn đặt lại MFA (khi mất thiết bị) để họ đăng ký TOTP và nhận mã khôi phục mới."""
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
            temp = "".join(secrets.choice(_ALPHABET) for _ in range(14))
            set_temp_password(user_id, hash_password(temp), int(time.time()) + TEMP_TTL)
            reset = request.form.get("reset_mfa") == "1"
            if reset:
                reset_mfa(user_id)
            _log("ADMIN_TEMP_PASSWORD", target, f"reset_mfa={'yes' if reset else 'no'}")
            return render_template("admin_temp_done.html", t=target, temp=temp, reset=reset)   # chỉ hiện một lần
        flash("Xác thực không đúng, chưa cấp mật khẩu tạm.")
    return render_template("admin_temp_password.html", t=target, use_totp=needs_totp(me))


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