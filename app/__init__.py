import hmac
import os
import secrets
from datetime import datetime

from dotenv import load_dotenv
from flask import Flask, abort, render_template, request, session

from .db import close_db, init_db
from .extensions import limiter


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(16)
    return session["csrf_token"]


def create_app(test_config=None):
    load_dotenv()
    app = Flask(__name__)
    app.config.from_mapping(
        SECRET_KEY=os.getenv("SECRET_KEY", ""),
        MFA_ENC_KEY=os.getenv("MFA_ENC_KEY", ""),
        ADMIN_CONTACT_EMAIL=os.getenv("ADMIN_CONTACT_EMAIL", ""),
        DATABASE=os.path.join(app.instance_path, "app.db"),
        CSRF_ENABLED=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",
    )
    if test_config:
        app.config.update(test_config)

    if not app.config["SECRET_KEY"]:
        raise RuntimeError("Thiếu SECRET_KEY (xem .env.example)")
    if len(bytes.fromhex(app.config["MFA_ENC_KEY"] or "")) != 32:
        raise RuntimeError("MFA_ENC_KEY phải là 64 ký tự hex (32 byte)")

    os.makedirs(os.path.dirname(app.config["DATABASE"]), exist_ok=True)
    app.teardown_appcontext(close_db)
    limiter.init_app(app)
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.jinja_env.filters["dt"] = lambda ts: datetime.fromtimestamp(ts).strftime("%d/%m/%Y %H:%M")

    @app.before_request
    def csrf_protect():
        if request.method == "POST" and app.config["CSRF_ENABLED"]:
            sent = request.form.get("csrf_token", "")
            if not hmac.compare_digest(session.get("csrf_token", ""), sent):
                abort(400)

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; form-action 'self'"
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    from .auth import bp
    app.register_blueprint(bp)

    from .docs import bp as docs_bp
    app.register_blueprint(docs_bp)

    from .admin import bp as admin_bp
    app.register_blueprint(admin_bp)

    from .account import bp as account_bp
    app.register_blueprint(account_bp)

    @app.context_processor
    def inject_nav_user():
        """Thanh điều hướng: chỉ hiện khi đã đăng nhập đầy đủ (không phải đang chờ bước MFA/đăng ký MFA)."""
        from .auth import must_enroll
        from .db import get_user
        user = get_user(session["uid"]) if "uid" in session else None
        if (user is not None and user["is_active"] and not must_enroll(user)
                and not user["must_change_password"]):
            return {"nav_user": user}
        return {"nav_user": None}

    @app.errorhandler(403)
    def forbidden(_e):
        return render_template("error.html", code=403, msg="Bạn không có quyền truy cập trang này."), 403

    @app.errorhandler(404)
    def not_found(_e):
        return render_template("error.html", code=404, msg="Không tìm thấy trang."), 404

    with app.app_context():
        init_db()
    return app