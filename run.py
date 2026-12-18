"""Chạy ứng dụng (môi trường học tập). Lần đầu tự tạo file .env chứa khóa ngẫu nhiên."""
from app.env import bootstrap_env

bootstrap_env()
from app import create_app  # noqa: E402

app = create_app()

if __name__ == "__main__":
    # Thật sự triển khai: đặt sau reverse proxy HTTPS, đặt COOKIE_SECURE=1, dùng gunicorn thay cho server dev.
    app.run(host="127.0.0.1", port=5000)
