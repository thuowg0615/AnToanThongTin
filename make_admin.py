"""Cấp quyền admin cho một tài khoản đã có (dùng khi DB cũ chưa có admin).

    python make_admin.py email@example.com
"""
import sys

from app import create_app
from app.db import get_db, set_role
from app.emailcheck import canonical

if len(sys.argv) != 2:
    sys.exit("Cách dùng: python make_admin.py <email>")

app = create_app()
with app.app_context():
    user = get_db().execute("SELECT id FROM users WHERE email=?", (canonical(sys.argv[1]),)).fetchone()
    if user is None:
        sys.exit("Không tìm thấy tài khoản.")
    set_role(user["id"], "admin")
    get_db().commit()
    print("Đã cấp quyền admin.")