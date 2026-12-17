"""Nhóm 5: Quản lý tài liệu (thêm, xem, sửa, xóa).
- User: chỉ thấy và thao tác trên tài liệu của mình; tài liệu của người khác trả về 404.
- Admin: thấy và quản lý tài liệu của mọi người (cột "Chủ sở hữu").
Xóa tài liệu yêu cầu xác thực lại (TOTP nếu hệ thống đang bật 2 lớp, ngược lại là mật khẩu)."""
from flask import (Blueprint, abort, flash, redirect, render_template, request,
                   session, url_for)

from .auth import confirm_identity, get_user, login_required, needs_totp
from .db import (create_document, delete_document, get_document, list_documents,
                 log_event, update_document)
from .extensions import limiter

bp = Blueprint("docs", __name__, url_prefix="/documents")

MAX_TITLE = 200
MAX_CONTENT = 20000


def _is_admin():
    return get_user(session["uid"])["role"] == "admin"


def _log(event, doc_id):
    user = get_user(session["uid"])
    log_event(user["id"], user["email"], event, f"doc_id={doc_id}")


def _owned_or_404(doc_id):
    doc = get_document(doc_id, session["uid"], any_owner=_is_admin())
    if doc is None:
        abort(404)  # không phân biệt "không tồn tại" và "của người khác"
    return doc


def _read_form():
    title = request.form.get("title", "").strip()
    content = request.form.get("content", "")
    error = None
    if not title:
        error = "Tiêu đề không được để trống."
    elif len(title) > MAX_TITLE:
        error = f"Tiêu đề tối đa {MAX_TITLE} ký tự."
    elif len(content) > MAX_CONTENT:
        error = f"Nội dung tối đa {MAX_CONTENT} ký tự."
    return title, content, error


@bp.route("/")
@login_required
def index():
    q = request.args.get("q", "").strip()[:100]
    return render_template("doc_list.html", docs=list_documents(session["uid"], q or None, any_owner=_is_admin()),
                           q=q, is_admin=_is_admin())


@bp.route("/new", methods=["GET", "POST"])
@login_required
def new():
    if request.method == "POST":
        title, content, error = _read_form()
        if error:
            flash(error)
            return render_template("doc_form.html", doc=None, title=title, content=content)
        doc_id = create_document(session["uid"], title, content)
        _log("DOC_CREATE", doc_id)
        return redirect(url_for("docs.view", doc_id=doc_id))
    return render_template("doc_form.html", doc=None, title="", content="")


@bp.route("/<int:doc_id>")
@login_required
def view(doc_id):
    return render_template("doc_view.html", doc=_owned_or_404(doc_id))


@bp.route("/<int:doc_id>/edit", methods=["GET", "POST"])
@login_required
def edit(doc_id):
    doc = _owned_or_404(doc_id)
    if request.method == "POST":
        title, content, error = _read_form()
        if error:
            flash(error)
            return render_template("doc_form.html", doc=doc, title=title, content=content)
        update_document(doc_id, session["uid"], title, content, any_owner=_is_admin())
        _log("DOC_UPDATE", doc_id)
        return redirect(url_for("docs.view", doc_id=doc_id))
    return render_template("doc_form.html", doc=doc, title=doc["title"], content=doc["content"])


@bp.route("/<int:doc_id>/delete", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per 15 minutes", methods=["POST"])
def delete(doc_id):
    doc = _owned_or_404(doc_id)
    user = get_user(session["uid"])
    if request.method == "POST":
        ok, locked = confirm_identity(user)
        if locked:
            session.clear()
            flash("Sai quá nhiều lần, tài khoản bị khóa tạm thời.")
            return redirect(url_for("auth.login"))
        if ok:
            delete_document(doc_id, session["uid"], any_owner=_is_admin())
            _log("DOC_DELETE", doc_id)
            flash("Đã xóa tài liệu.")
            return redirect(url_for("docs.index"))
        flash("Xác thực không đúng, tài liệu chưa bị xóa.")
    return render_template("doc_delete.html", doc=doc, user=user, use_totp=needs_totp(user))
