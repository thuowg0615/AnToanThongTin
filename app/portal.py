"""Nghiệp vụ phía người dùng: trang chủ, hồ sơ, bảo mật, lịch sử, điểm, tài liệu (CRUD)."""
import re

from flask import abort, flash, g, redirect, render_template, request, url_for

from . import security as sec
from . import soc, util

CATEGORIES = ["Học tập", "Ghi chú", "Cá nhân", "Khác"]
LOGIN_EVENTS = ("login_success", "login_password_fail", "mfa_fail", "login_blocked", "mfa_blocked",
                "login_blocked_locked", "login_without_mfa", "new_ip_login", "new_device_login",
                "recovery_code_used", "logout", "session_expired", "session_revoked")


def register(app, c):
    db, audit, enc, dec = c.db, c.audit, c.enc, c.dec
    login_required, role_required = c.login_required, c.role_required
    staff_required = role_required("lecturer", "admin")

    app.jinja_env.filters["ev_label"] = soc.label
    app.jinja_env.filters["ev_sev"] = soc.severity

    def pii(u, field):
        return dec("pii", f"pii:{u['id']}:{field}", u[f"{field}_enc"])

    def my_grades(uid):
        rows = db().execute("SELECT * FROM grades WHERE student_id=? ORDER BY term DESC, course_code", (uid,)).fetchall()
        out = []
        for r in rows:
            try:
                sc = float(dec("grades", f"grade:{uid}", r["score_enc"]))
            except ValueError:
                sc = None
            out.append(dict(r, score=sc, letter=util.letter(sc) if sc is not None else "-"))
        return out

    # ------------------------------------------------------------ trang chủ
    @app.get("/home")
    @login_required
    def home():
        u = g.cu
        notes = db().execute("SELECT * FROM notifications WHERE user_id=? AND read=0 ORDER BY id", (u["id"],)).fetchall()
        db().execute("UPDATE notifications SET read=1 WHERE user_id=? AND read=0", (u["id"],))
        db().commit()
        grades = my_grades(u["id"]) if u["role"] == "student" else []
        gpa = util.gpa([(x["score"], x["credits"]) for x in grades if x["score"] is not None])
        ndocs = db().execute("SELECT COUNT(*) c FROM documents WHERE owner_id=?", (u["id"],)).fetchone()["c"]
        recent = db().execute(
            "SELECT * FROM audit_log WHERE username=? AND event IN ({}) ORDER BY id DESC LIMIT 6".format(
                ",".join("?" * len(LOGIN_EVENTS))), (u["username"], *LOGIN_EVENTS)).fetchall()
        return render_template("home.html", notes=notes, gpa=gpa, ngrades=len(grades), ndocs=ndocs, recent=recent)

    # --------------------------------------------------------------- hồ sơ
    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile():
        u = g.cu
        if request.method == "POST":
            f = request.form
            new = {"full_name": " ".join(f.get("full_name", "").split()), "email": f.get("email", "").strip(),
                   "phone": f.get("phone", "").strip(), "address": " ".join(f.get("address", "").split())}
            errs = []
            if not 2 <= len(new["full_name"]) <= 80:
                errs.append("Họ tên 2–80 ký tự.")
            if not util.EMAIL_RE.match(new["email"]) or len(new["email"]) > 120:
                errs.append("Email không hợp lệ.")
            if new["phone"] and not util.PHONE_RE.match(new["phone"]):
                errs.append("Số điện thoại không hợp lệ.")
            if len(new["address"]) > 200:
                errs.append("Địa chỉ tối đa 200 ký tự.")
            if errs:
                for e in errs:
                    flash(e)
                return render_template("profile.html", u=u, vals=new), 400
            old = {"full_name": u["full_name"] or "", "email": pii(u, "email"),
                   "phone": pii(u, "phone"), "address": pii(u, "address")}
            labels = {"full_name": "Họ tên", "email": "Email", "phone": "Điện thoại", "address": "Địa chỉ"}
            changes = {labels[k]: (old[k], new[k]) for k in new if old[k] != new[k]}
            if not changes:
                flash("Không có thay đổi nào để lưu.")
                return redirect(url_for("profile"))
            db().execute("UPDATE users SET full_name=?, email_enc=?, phone_enc=?, address_enc=? WHERE id=?",
                         (new["full_name"], enc("pii", f"pii:{u['id']}:email", new["email"]),
                          enc("pii", f"pii:{u['id']}:phone", new["phone"]),
                          enc("pii", f"pii:{u['id']}:address", new["address"]), u["id"]))
            db().commit()
            c.log_change(u, "profile", u["id"], "updated", changes, event="profile_updated")
            flash("Đã cập nhật hồ sơ.")
            return redirect(url_for("profile"))
        vals = {"full_name": u["full_name"] or "", "email": pii(u, "email"), "phone": pii(u, "phone"),
                "address": pii(u, "address")}
        return render_template("profile.html", u=u, vals=vals)

    # -------------------------------------------------- bảo mật tài khoản
    def verify_second_factor(u, code):
        if not u["mfa_enabled"]:
            return True, None
        step = sec.verify_totp(c.user_secret(u), code, app.clock(), u["last_totp_step"])
        return step is not None, step

    @app.route("/account/password", methods=["GET", "POST"])
    @login_required
    def change_password():
        u = g.cu
        if request.method == "POST":
            if c.lock_remaining(u["username"]):
                flash(c.GENERIC)
                return render_template("password.html"), 429
            f = request.form
            pw_ok = sec.verify_password(u["password_hash"], f.get("current", ""))
            mfa_ok, step = verify_second_factor(u, f.get("code", ""))
            c.record_attempt(u["username"], "pwchange", pw_ok and mfa_ok)
            if not (pw_ok and mfa_ok):
                audit("password_change_fail", u["username"])
                flash("Mật khẩu hiện tại hoặc mã xác thực không đúng.")
                return render_template("password.html"), 401
            new = f.get("new", "")
            errs = sec.validate_password(new, u["username"])
            if new != f.get("confirm", ""):
                errs.append("Mật khẩu xác nhận không khớp.")
            if sec.verify_password(u["password_hash"], new):
                errs.append("Mật khẩu mới phải khác mật khẩu hiện tại.")
            if errs:
                for e in errs:
                    flash(e)
                return render_template("password.html"), 400
            if step is not None:
                db().execute("UPDATE users SET last_totp_step=? WHERE id=?", (step, u["id"]))
            db().execute("UPDATE users SET password_hash=? WHERE id=?", (sec.hash_password(new), u["id"]))
            db().commit()
            c.revoke_sessions(u["id"], "password_changed", except_id=g.sess_id)
            c.notify(u, "Mật khẩu của bạn vừa được đổi; các phiên đăng nhập khác đã bị thu hồi.")
            c.log_change(u, "security", u["id"], "password_changed", {"mật khẩu": ("(ẩn)", "(đã đổi, giá trị không được lưu)")},
                         event="password_changed")
            flash("Đã đổi mật khẩu. Các thiết bị khác đã bị đăng xuất.")
            return redirect(url_for("security"))
        return render_template("password.html")

    @app.get("/account/security")
    @login_required
    def security():
        u = g.cu
        left = db().execute("SELECT COUNT(*) c FROM recovery_codes WHERE user_id=? AND used_at IS NULL",
                            (u["id"],)).fetchone()["c"]
        devices = db().execute("SELECT * FROM devices WHERE user_id=? ORDER BY last_seen DESC", (u["id"],)).fetchall()
        return render_template("security.html", left=left, devices=devices, can_disable=(u["role"] == "student"))

    @app.post("/account/mfa/disable")
    @login_required
    def mfa_disable():
        u = g.cu
        if u["role"] != "student":      # chính sách: giảng viên/quản trị bắt buộc dùng MFA
            audit("mfa_disable_denied", u["username"])
            abort(403)
        if not u["mfa_enabled"]:
            return redirect(url_for("security"))
        if c.lock_remaining(u["username"]):
            flash(c.GENERIC)
            return redirect(url_for("security"))
        pw_ok = sec.verify_password(u["password_hash"], request.form.get("password", ""))
        mfa_ok, step = verify_second_factor(u, request.form.get("code", ""))
        c.record_attempt(u["username"], "mfa_disable", pw_ok and mfa_ok)
        if not (pw_ok and mfa_ok):
            audit("mfa_disable_fail", u["username"])
            flash("Mật khẩu hoặc mã xác thực không đúng.")
            return redirect(url_for("security"))
        db().execute("UPDATE users SET mfa_enabled=0, mfa_optout=1, totp_secret_enc=NULL, last_totp_step=NULL WHERE id=?",
                     (u["id"],))
        db().execute("DELETE FROM recovery_codes WHERE user_id=?", (u["id"],))
        db().commit()
        c.revoke_sessions(u["id"], "mfa_disabled", except_id=g.sess_id)
        c.notify(u, "Bạn đã TẮT xác thực đa yếu tố. Tài khoản chỉ còn được bảo vệ bằng mật khẩu.")
        c.log_change(u, "security", u["id"], "disabled", {"mfa": ("bật", "tắt")}, event="mfa_disabled")
        flash("Đã tắt MFA. Bạn nên bật lại để bảo vệ điểm và hồ sơ.")
        return redirect(url_for("security"))

    # ------------------------------------------------------------ lịch sử
    @app.get("/history")
    @login_required
    def history():
        u = g.cu
        events = db().execute(
            "SELECT * FROM audit_log WHERE username=? AND event IN ({}) ORDER BY id DESC LIMIT 100".format(
                ",".join("?" * len(LOGIN_EVENTS))), (u["username"], *LOGIN_EVENTS)).fetchall()
        rows = db().execute("SELECT * FROM change_log WHERE target_user_id=? ORDER BY id DESC LIMIT 100", (u["id"],)).fetchall()
        changes = [dict(r, diff=c.read_changes(r)) for r in rows]
        return render_template("history.html", events=events, changes=changes)

    # -------------------------------------------------------------- điểm
    @app.get("/grades")
    @login_required
    def grades():
        u = g.cu
        if u["role"] != "student":
            return redirect(url_for("staff_grades"))
        rows = my_grades(u["id"])
        terms = {}
        for r in rows:
            terms.setdefault(r["term"], []).append(r)
        gpa = util.gpa([(x["score"], x["credits"]) for x in rows if x["score"] is not None])
        return render_template("grades.html", terms=terms, gpa=gpa, credits=sum(x["credits"] for x in rows))

    def student_or_404(uid):
        s = db().execute("SELECT * FROM users WHERE id=? AND role='student'", (uid,)).fetchone()
        if not s:
            abort(404)
        return s

    @app.get("/staff/grades")
    @staff_required
    def staff_grades():
        q = request.args.get("q", "").strip()[:40]
        like = f"%{q}%"
        rows = db().execute("""SELECT u.id, u.username, u.full_name, u.student_code,
                 (SELECT COUNT(*) FROM grades g WHERE g.student_id=u.id) n FROM users u
                 WHERE u.role='student' AND (?='' OR u.username LIKE ? OR u.full_name LIKE ? OR u.student_code LIKE ?)
                 ORDER BY u.student_code""", (q, like, like, like)).fetchall()
        return render_template("staff_grades.html", rows=rows, q=q)

    @app.route("/staff/students/<int:uid>/grades", methods=["GET", "POST"])
    @staff_required
    def staff_student_grades(uid):
        s = student_or_404(uid)
        if request.method == "POST":
            f = request.form
            code = f.get("course_code", "").strip().upper()
            name = " ".join(f.get("course_name", "").split())
            term = f.get("term", "").strip()
            score = util.parse_score(f.get("score", ""))
            try:
                credits = int(f.get("credits", ""))
            except ValueError:
                credits = 0
            errs = []
            if not re.fullmatch(r"[A-Z0-9]{2,12}", code):
                errs.append("Mã môn 2–12 ký tự chữ/số.")
            if not 2 <= len(name) <= 80:
                errs.append("Tên môn 2–80 ký tự.")
            if not re.fullmatch(r"\d{4}-[1-3]", term):
                errs.append("Học kỳ dạng 2026-1.")
            if not 1 <= credits <= 10:
                errs.append("Số tín chỉ 1–10.")
            if score is None:
                errs.append("Điểm phải từ 0 đến 10.")
            if not errs and db().execute("SELECT 1 FROM grades WHERE student_id=? AND course_code=? AND term=?",
                                         (s["id"], code, term)).fetchone():
                errs.append("Môn này đã có điểm trong học kỳ; hãy sửa dòng hiện có.")
            if errs:
                for e in errs:
                    flash(e)
            else:
                cur = db().execute("""INSERT INTO grades(student_id,course_code,course_name,credits,term,score_enc,
                                      created_by,created_at,updated_by,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)""",
                                   (s["id"], code, name, credits, term, enc("grades", f"grade:{s['id']}", str(score)),
                                    g.cu["username"], app.clock(), g.cu["username"], app.clock()))
                db().commit()
                c.log_change(s, "grade", cur.lastrowid, "created",
                             {"Môn": (None, f"{code} - {name}"), "Học kỳ": (None, term), "Tín chỉ": (None, str(credits)),
                              "Điểm": (None, str(score))}, event="grade_created")
                c.notify(s, f"Điểm môn {code} ({term}) vừa được cập nhật bởi {g.cu['username']}.")
                flash("Đã thêm điểm.")
            return redirect(url_for("staff_student_grades", uid=uid))
        return render_template("staff_student_grades.html", s=s, rows=my_grades(uid))

    def grade_or_404(gid):
        r = db().execute("SELECT * FROM grades WHERE id=?", (gid,)).fetchone()
        if not r:
            abort(404)
        return r, student_or_404(r["student_id"])

    @app.post("/staff/grades/<int:gid>/update")
    @staff_required
    def staff_grade_update(gid):
        r, s = grade_or_404(gid)
        f = request.form
        old_score = dec("grades", f"grade:{s['id']}", r["score_enc"])
        score = util.parse_score(f.get("score", ""))
        name = " ".join(f.get("course_name", "").split())
        term = f.get("term", "").strip()
        try:
            credits = int(f.get("credits", ""))
        except ValueError:
            credits = 0
        if score is None or not 2 <= len(name) <= 80 or not re.fullmatch(r"\d{4}-[1-3]", term) or not 1 <= credits <= 10:
            flash("Dữ liệu không hợp lệ (điểm 0–10, tín chỉ 1–10, học kỳ dạng 2026-1).")
            return redirect(url_for("staff_student_grades", uid=s["id"]))
        old = {"Điểm": old_score, "Tín chỉ": str(r["credits"]), "Học kỳ": r["term"], "Tên môn": r["course_name"]}
        new = {"Điểm": str(score), "Tín chỉ": str(credits), "Học kỳ": term, "Tên môn": name}
        changes = {k: (old[k], new[k]) for k in new if old[k] != new[k]}
        if not changes:
            flash("Không có thay đổi.")
            return redirect(url_for("staff_student_grades", uid=s["id"]))
        db().execute("UPDATE grades SET course_name=?, credits=?, term=?, score_enc=?, updated_by=?, updated_at=? WHERE id=?",
                     (name, credits, term, enc("grades", f"grade:{s['id']}", str(score)), g.cu["username"], app.clock(), gid))
        db().commit()
        c.log_change(s, "grade", gid, "updated", {f"{r['course_code']} · {k}": v for k, v in changes.items()},
                     event="grade_updated")
        c.notify(s, f"Điểm môn {r['course_code']} vừa được thay đổi bởi {g.cu['username']}. Xem chi tiết ở mục Lịch sử.")
        flash("Đã cập nhật điểm.")
        return redirect(url_for("staff_student_grades", uid=s["id"]))

    @app.post("/staff/grades/<int:gid>/delete")
    @staff_required
    def staff_grade_delete(gid):
        r, s = grade_or_404(gid)
        old_score = dec("grades", f"grade:{s['id']}", r["score_enc"])
        db().execute("DELETE FROM grades WHERE id=?", (gid,))
        db().commit()
        c.log_change(s, "grade", gid, "deleted",
                     {"Môn": (f"{r['course_code']} - {r['course_name']}", None), "Học kỳ": (r["term"], None),
                      "Điểm": (old_score, None)}, event="grade_deleted")
        c.notify(s, f"Điểm môn {r['course_code']} ({r['term']}) đã bị xóa bởi {g.cu['username']}.")
        flash("Đã xóa điểm.")
        return redirect(url_for("staff_student_grades", uid=s["id"]))

    # ---------------------------------------------------------- tài liệu
    def doc_body(d):
        return dec("docs", f"doc:{d['owner_id']}", d["body_enc"])

    def doc_or_404(did, owner_only=False):
        d = db().execute("""SELECT d.*, u.full_name owner_name, u.username owner_username FROM documents d
                            JOIN users u ON u.id=d.owner_id WHERE d.id=?""", (did,)).fetchone()
        if not d:
            abort(404)
        if d["owner_id"] != g.cu["id"] and (owner_only or d["visibility"] != "course"):
            abort(404)             # không tiết lộ tài liệu riêng của người khác có tồn tại hay không
        return d

    @app.get("/documents")
    @login_required
    def documents():
        u = g.cu
        mine = db().execute("SELECT * FROM documents WHERE owner_id=? ORDER BY id DESC", (u["id"],)).fetchall()
        shared = db().execute("""SELECT d.*, u.full_name owner_name FROM documents d JOIN users u ON u.id=d.owner_id
                                 WHERE d.visibility='course' AND d.owner_id<>? ORDER BY d.id DESC""", (u["id"],)).fetchall()
        return render_template("documents.html", mine=mine, shared=shared)

    def read_doc_form(staff):
        f = request.form
        title, body = f.get("title", "").strip(), f.get("body", "").strip()
        cat = f.get("category", "Khác") if f.get("category") in CATEGORIES else "Khác"
        vis = "course" if (staff and f.get("visibility") == "course") else "private"
        errs = []
        if not 1 <= len(title) <= 200:
            errs.append("Tiêu đề 1–200 ký tự.")
        if len(body) > 5000:
            errs.append("Nội dung tối đa 5000 ký tự.")
        return {"title": title, "body": body, "category": cat, "visibility": vis}, errs

    @app.route("/documents/new", methods=["GET", "POST"])
    @login_required
    def document_new():
        u = g.cu
        staff = u["role"] in ("lecturer", "admin")
        if request.method == "POST":
            v, errs = read_doc_form(staff)
            if errs:
                for e in errs:
                    flash(e)
                return render_template("document_form.html", d=v, cats=CATEGORIES, staff=staff, new=True), 400
            cur = db().execute("""INSERT INTO documents(owner_id,title,body,body_enc,category,visibility,created_at,updated_at,updated_by)
                                  VALUES(?,?,?,?,?,?,?,?,?)""",
                               (u["id"], v["title"], "", enc("docs", f"doc:{u['id']}", v["body"]), v["category"],
                                v["visibility"], app.clock(), app.clock(), u["username"]))
            db().commit()
            c.log_change(u, "document", cur.lastrowid, "created",
                         {"Tiêu đề": (None, v["title"]), "Phân loại": (None, v["category"]),
                          "Chia sẻ": (None, v["visibility"]), "Nội dung": (None, v["body"])}, event="document_created")
            flash("Đã thêm tài liệu.")
            return redirect(url_for("document_view", did=cur.lastrowid))
        return render_template("document_form.html", d={"title": "", "body": "", "category": "Học tập", "visibility": "private"},
                               cats=CATEGORIES, staff=staff, new=True)

    @app.get("/documents/<int:did>")
    @login_required
    def document_view(did):
        d = doc_or_404(did)
        return render_template("document_view.html", d=d, body=doc_body(d), mine=(d["owner_id"] == g.cu["id"]))

    @app.route("/documents/<int:did>/edit", methods=["GET", "POST"])
    @login_required
    def document_edit(did):
        d = doc_or_404(did, owner_only=True)
        u = g.cu
        staff = u["role"] in ("lecturer", "admin")
        if request.method == "POST":
            v, errs = read_doc_form(staff)
            if errs:
                for e in errs:
                    flash(e)
                return render_template("document_form.html", d=v, cats=CATEGORIES, staff=staff, new=False, did=did), 400
            old = {"Tiêu đề": d["title"], "Phân loại": d["category"] or "", "Chia sẻ": d["visibility"], "Nội dung": doc_body(d)}
            new = {"Tiêu đề": v["title"], "Phân loại": v["category"], "Chia sẻ": v["visibility"], "Nội dung": v["body"]}
            changes = {k: (old[k], new[k]) for k in new if old[k] != new[k]}
            if not changes:
                flash("Không có thay đổi.")
                return redirect(url_for("document_view", did=did))
            db().execute("""UPDATE documents SET title=?, body_enc=?, category=?, visibility=?, updated_at=?, updated_by=?
                            WHERE id=?""", (v["title"], enc("docs", f"doc:{u['id']}", v["body"]), v["category"],
                                            v["visibility"], app.clock(), u["username"], did))
            db().commit()
            c.log_change(u, "document", did, "updated", changes, event="document_updated")
            flash("Đã cập nhật tài liệu.")
            return redirect(url_for("document_view", did=did))
        form = {"title": d["title"], "body": doc_body(d), "category": d["category"], "visibility": d["visibility"]}
        return render_template("document_form.html", d=form, cats=CATEGORIES, staff=staff, new=False, did=did)

    @app.post("/documents/<int:did>/delete")
    @login_required
    def document_delete(did):
        d = doc_or_404(did, owner_only=True)
        u = g.cu
        body = doc_body(d)
        db().execute("DELETE FROM documents WHERE id=? AND owner_id=?", (did, u["id"]))
        db().commit()
        c.log_change(u, "document", did, "deleted", {"Tiêu đề": (d["title"], None), "Nội dung": (body, None)},
                     event="document_deleted")
        flash("Đã xóa tài liệu.")
        return redirect(url_for("documents"))
