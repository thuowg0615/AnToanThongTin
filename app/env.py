"""Tự tạo và nạp file .env (tiện cho môi trường học tập/dev, tránh phải đặt biến môi trường thủ công).

Lần chạy đầu tiên sinh ba khóa ngẫu nhiên vào .env. Môi trường thật phải dùng KMS/secret manager.
"""
import base64
import os
import secrets

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def bootstrap_env(path=None):
    path = path or os.path.join(ROOT, ".env")
    values = {}
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                values[k.strip()] = v.strip()
    new = {
        "MFA_MASTER_KEY": lambda: base64.b64encode(os.urandom(32)).decode(),
        "RECOVERY_PEPPER": lambda: base64.b64encode(os.urandom(32)).decode(),
        "SECRET_KEY": lambda: secrets.token_hex(32),
    }
    created = [k for k in new if not values.get(k) and not os.environ.get(k)]
    if created:
        with open(path, "a", encoding="utf-8") as f:
            for k in created:
                values[k] = new[k]()
                f.write(f"{k}={values[k]}\n")
        print(f"[env] Đã tạo khóa mới trong {path}: {', '.join(created)}. Hãy GIỮ file này (mất file = mất dữ liệu đã mã hóa).")
    for k, v in values.items():
        os.environ.setdefault(k, v)
    os.environ.setdefault("DATABASE", os.path.join(ROOT, "portal.db"))
    os.environ.setdefault("AUDIT_FILE", os.path.join(ROOT, "audit.log"))
    return path
