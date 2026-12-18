"""Khu quản trị: SOC, quản lý người dùng, nhật ký thay đổi dữ liệu, nhật ký hệ thống, xuất CSV."""
import csv
import io

from flask import Response, abort, flash, g, redirect, render_template, request, url_for

from . import soc, util
from .chain import verify_change_chain, verify_chain

LOGIN_EVENTS = ("login_success", "login_password_fail", "mfa_fail", "login_blocked", "mfa_blocked",
                "login_blocked_locked", "login_without_mfa", "new_ip_login", "new_device_login",
                "recovery_code_used", "logout", "session_expired")
ACTIONS = ("unlock", "reset_mfa", "revoke_sessions", "lock_account", "unlock_account")


def register(app, c):
    db, audit, admin_required = c.db, c.audit, c.admin_required

    def csv_safe(v):
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v

    def chains():
        a, ch = verify_chain(db()), verify_change_chain(db())
        if not a[0]:
            return a, ch, (False, f"audit_log #{a[1]}")
        if not ch[0]:
            return a, ch, (False, f"change_log #{ch[1]}")
        return a, ch, (True, None)

    # ------------------------------------------------------------------ SOC
    @app.get("/admin/soc")
    @admin_required
    def soc_dashboard():
        now = app.clock()
        a, ch, combined = chains()
        alerts = soc.detect(db(), now, combined)
        audit("admin_view_soc", g.cu["username"])
        return render_template("soc.html", chain=a, chain_changes=ch, alerts=alerts, stats=soc.stats(db(), now),
                               events=soc.recent_events(db(), 50))

    # ------------------------------------------------------------ người dùng
    @app.get("/admin/users")
    @admin_required
    def admin_users():
        now = app.clock()
        rows = db().execute("SELECT * FROM users ORDER BY id").fetchall()
        fails = {r["username"]: r["c"] for r in db().execute(
            "SELECT username, COUNT(*) c FROM login_attempts WHERE success=0 AND ts>? GROUP BY username",
            (now - app.config["FAIL_WINDOW"],))}
        return render_template("admin_users.html", rows=rows, fails=fails, me=g.cu["id"],
                               max_fails=app.config["MAX_FAILS"])

    def user_or_404(uid):
        u = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u:
            abort(404)
        return u

    @app.get("/admin/users/<int:uid>")
    @admin_required
    def admin_user_detail(uid):
        u = user_or_404(uid)
        pii = {f: c.dec("pii", f"pii:{uid}:{f}", u[f"{f}_enc"]) for f in ("email", "phone", "address")}
        left = db().execute("SELECT COUNT(*) c FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (uid,)).fetchone()["c"]
        sessions = db().execute("SELECT * FROM sessions WHERE user_id=? AND revoked=0 ORDER BY last_seen DESC", (uid,)).fetchall()
        devices = db().execute("SELECT * FROM devices WHERE user_id=? ORDER BY last_seen DESC", (uid,)).fetchall()
        logins = db().execute("SELECT * FROM audit_log WHERE username=? AND event IN ({}) ORDER BY id DESC LIMIT 40".format(
            ",".join("?" * len(LOGIN_EVENTS))), (u["username"], *LOGIN_EVENTS)).fetchall()
        rows = db().execute("SELECT * FROM change_log WHERE target_user_id=? OR actor_id=? ORDER BY id DESC LIMIT 100",
                            (uid, uid)).fetchall()
        changes = [dict(r, diff=c.read_changes(r)) for r in rows]
        docs = db().execute("SELECT id, title, category, visibility, updated_at FROM documents WHERE owner_id=? ORDER BY id DESC",
                            (uid,)).fetchall()
        grades = []
        for r in db().execute("SELECT * FROM grades WHERE student_id=? ORDER BY term DESC, course_code", (uid,)):
            grades.append(dict(r, score=c.dec("grades", f"grade:{uid}", r["score_enc"])))
        audit("admin_view_user", g.cu["username"], f"target={u['username']}")
        return render_template("admin_user_detail.html", u=u, pii=pii, left=left, sessions=sessions, devices=devices,
                               logins=logins, changes=changes, docs=docs, grades=grades, roles=c.ROLES, now=app.clock())

    @app.post("/admin/users/<int:uid>/role")
    @admin_required
    def admin_set_role(uid):
        t, me = user_or_404(uid), g.cu
        new = request.form.get("role", "")
        if new not in c.ROLES or t["id"] == me["id"]:
            flash("Không thể đổi vai trò (vai trò không hợp lệ hoặc là chính bạn).")
            return redirect(url_for("admin_user_detail", uid=uid))
        if new != t["role"]:
            db().execute("UPDATE users SET role=? WHERE id=?", (new, uid))
            db().commit()
            c.revoke_sessions(uid, "role_changed")
            c.log_change(t, "account", uid, "role_changed", {"Vai trò": (t["role"], new)}, event="role_changed")
            c.notify(t, f"Vai trò của bạn được đổi thành {new} bởi quản trị viên.")
            flash(f"Đã đổi vai trò của {t['username']} thành {new}.")
        return redirect(url_for("admin_user_detail", uid=uid))

    @app.post("/admin/users/<int:uid>/<action>")
    @admin_required
    def admin_action(uid, action):
        t, me = user_or_404(uid), g.cu
        if action not in ACTIONS:
            abort(404)
        if action == "unlock":
            db().execute("DELETE FROM login_attempts WHERE username=? AND success=0", (t["username"],))
            db().commit()
            msg = "Quản trị viên đã mở khóa giới hạn đăng nhập cho tài khoản của bạn."
        elif action == "revoke_sessions":
            c.revoke_sessions(t["id"], "admin")
            msg = "Quản trị viên đã thu hồi mọi phiên đăng nhập của bạn."
        elif action == "lock_account":
            reason = " ".join(request.form.get("reason", "").split())[:200] or "Quản trị viên khóa"
            if t["id"] == me["id"]:
                flash("Không thể tự khóa tài khoản của chính mình.")
                return redirect(url_for("admin_users"))
            db().execute("UPDATE users SET locked=1, locked_reason=?, locked_at=? WHERE id=?", (reason, app.clock(), uid))
            db().commit()
            c.revoke_sessions(uid, "account_locked")
            c.log_change(t, "account", uid, "locked", {"Trạng thái": ("hoạt động", f"bị khóa ({reason})")}, event="account_locked")
            msg = f"Tài khoản của bạn bị khóa: {reason}"
        elif action == "unlock_account":
            db().execute("UPDATE users SET locked=0, locked_reason=NULL, locked_at=NULL WHERE id=?", (uid,))
            db().execute("DELETE FROM login_attempts WHERE username=? AND success=0", (t["username"],))
            db().commit()
            c.log_change(t, "account", uid, "unlocked", {"Trạng thái": ("bị khóa", "hoạt động")}, event="account_unlocked")
            msg = "Tài khoản của bạn đã được mở khóa."
        else:  # reset_mfa
            if t["id"] == me["id"]:
                flash("Không thể tự đặt lại MFA của chính mình; cần quản trị viên khác.")
                return redirect(url_for("admin_users"))
            db().execute("UPDATE users SET mfa_enabled=0, mfa_optout=0, totp_secret_enc=NULL, last_totp_step=NULL WHERE id=?", (uid,))
            db().execute("DELETE FROM recovery_codes WHERE user_id=?", (uid,))
            db().commit()
            c.revoke_sessions(uid, "admin_reset_mfa")
            c.log_change(t, "security", uid, "reset", {"MFA": ("bật/tắt", "quản trị đặt lại, chờ đăng ký thiết bị mới")})
            msg = "Quản trị viên đã đặt lại MFA của bạn; hãy đăng ký lại thiết bị."
        c.notify(t, msg)
        audit("admin_action", me["username"], f"{action} target={t['username']}")
        flash(f"Đã thực hiện {action} cho {t['username']}.")
        back = request.form.get("back")
        return redirect(url_for("admin_user_detail", uid=uid) if back == "detail" else url_for("admin_users"))

    # ------------------------------------------------- nhật ký thay đổi dữ liệu
    @app.get("/admin/changes")
    @admin_required
    def admin_changes():
        a = request.args
        where, params = ["1=1"], []
        user = a.get("user", "").strip().lower()
        if user:
            where.append("(target_name=? OR actor_name=?)")
            params += [user, user]
        for key, col in (("entity", "entity"), ("action", "action")):
            if a.get(key):
                where.append(f"{col}=?")
                params.append(a[key])
        rows = db().execute(f"SELECT * FROM change_log WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT 200", params).fetchall()
        changes = [dict(r, diff=c.read_changes(r)) for r in rows]
        ch = verify_change_chain(db())
        audit("admin_view_changes", g.cu["username"], f"filter user={user or '*'} entity={a.get('entity') or '*'}")
        return render_template("admin_changes.html", changes=changes, chain=ch, f=a,
                               entities=[r[0] for r in db().execute("SELECT DISTINCT entity FROM change_log ORDER BY 1")])

    # ----------------------------------------------------- nhật ký hệ thống
    def audit_query(a):
        where, params = ["1=1"], []
        if a.get("user", "").strip():
            where.append("username=?")
            params.append(a["user"].strip().lower())
        if a.get("event"):
            where.append("event=?")
            params.append(a["event"])
        if a.get("severity") in soc.ORDER:
            inc, exc = soc.events_of(a["severity"])
            if exc is not None:
                where.append("event NOT IN ({})".format(",".join("?" * len(exc))) if exc else "1=1")
                params += exc
            else:
                where.append("event IN ({})".format(",".join("?" * len(inc))) if inc else "0=1")
                params += inc
        if a.get("q", "").strip():
            where.append("(detail LIKE ? OR ip LIKE ?)")
            params += [f"%{a['q'].strip()}%"] * 2
        return " AND ".join(where), params

    @app.get("/admin/audit")
    @admin_required
    def admin_audit():
        a = request.args
        w, p = audit_query(a)
        try:
            page = max(1, int(a.get("page", "1")))
        except ValueError:
            page = 1
        total = db().execute(f"SELECT COUNT(*) c FROM audit_log WHERE {w}", p).fetchone()["c"]
        rows = db().execute(f"SELECT * FROM audit_log WHERE {w} ORDER BY id DESC LIMIT 50 OFFSET ?", p + [(page - 1) * 50]).fetchall()
        audit("admin_view_audit", g.cu["username"], f"total={total}")
        return render_template("admin_audit.html", rows=rows, total=total, page=page, pages=max(1, (total + 49) // 50), f=a,
                               events=[r[0] for r in db().execute("SELECT DISTINCT event FROM audit_log ORDER BY 1")],
                               sevs=list(soc.ORDER))

    @app.get("/admin/audit.csv")
    @admin_required
    def admin_audit_csv():
        w, p = audit_query(request.args)
        rows = db().execute(f"SELECT * FROM audit_log WHERE {w} ORDER BY id DESC LIMIT 5000", p).fetchall()
        out = io.StringIO()
        out.write("\ufeff")        # BOM để Excel đọc đúng tiếng Việt
        wr = csv.writer(out)
        wr.writerow(["id", "thời gian (VN)", "mức", "sự kiện", "tài khoản", "ip", "chi tiết", "hash"])
        for r in rows:
            wr.writerow([r["id"], util.vn_time(r["ts"]), soc.severity(r["event"]), r["event"],
                         csv_safe(r["username"]), r["ip"], csv_safe(r["detail"]), r["hash"]])
        audit("admin_export_audit", g.cu["username"], f"rows={len(rows)}")
        return Response(out.getvalue(), mimetype="text/csv; charset=utf-8",
                        headers={"Content-Disposition": "attachment; filename=audit_log.csv"})
