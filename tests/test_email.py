import pytest

from app.db import get_db
from app.emailcheck import canonical, validate_email

PW = "CorrectHorse#42"


@pytest.mark.parametrize("raw,ok", [
    ("abc@gmail.com", "abc@gmail.com"),
    ("a.b_c-d+e@example.com", "a.b_c-d+e@example.com"),
    ("  Nguyen.Van@Example.COM ", "nguyen.van@example.com"),     # chữ thường toàn bộ
    ("a.bc@gmail.com", "abc@gmail.com"),                          # Gmail bỏ dấu chấm
    ("a.b.c@googlemail.com", "abc@gmail.com"),
    ("a" * 64 + "@example.com", "a" * 64 + "@example.com"),
])
def test_valid(raw, ok):
    assert validate_email(raw) == (ok, None)


@pytest.mark.parametrize("raw", [
    "nguyen van a@gmail.com",        # khoảng trắng
    "nguyễnvănan@gmail.com",         # dấu tiếng Việt
    ".abc@example.com", "abc.@example.com", "a..bc@example.com",   # vị trí dấu chấm
    "a" * 65 + "@example.com",       # local > 64
    "a@" + "b" * 250 + ".com",       # tổng > 254
    "a#b@example.com", "a!b@example.com", "a(b)@example.com",       # ký tự không cho phép
    "abc", "abc@", "@example.com", "a@@example.com", "a@b",        # thiếu phần
    "a@-example.com", "a@example..com", "a@example.c0m",
    "...@gmail.com", "",
])
def test_invalid(raw):
    email, err = validate_email(raw)
    assert email is None and err


def test_canonical_is_lenient():
    assert canonical(" A.B.C@Gmail.com ") == "abc@gmail.com"
    assert canonical("khong-co-at") == "khong-co-at"
    assert canonical("") == "" and canonical(None) == ""


def test_register_rejects_bad_email(app):
    c = app.test_client()
    r = c.post("/register", data={"email": "nguyễnvănan@gmail.com", "password": PW}, follow_redirects=True)
    assert "dấu tiếng Việt" in r.get_data(as_text=True)
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0


def test_gmail_dot_variants_are_one_mailbox(app):
    c = app.test_client()
    c.post("/register", data={"email": "A.bc@gmail.com", "password": PW})
    r = c.post("/register", data={"email": "ab.c@gmail.com", "password": PW}, follow_redirects=True)
    assert "đã được đăng ký" in r.get_data(as_text=True)                 # trùng hộp thư
    with app.app_context():
        assert [x["email"] for x in get_db().execute("SELECT email FROM users")] == ["abc@gmail.com"]
    # đăng nhập bằng bất kỳ biến thể nào (kể cả viết hoa) đều vào đúng tài khoản
    for variant in ("abc@gmail.com", "a.b.c@gmail.com", "ABC@Gmail.com"):
        u = app.test_client()
        r = u.post("/login", data={"email": variant, "password": PW})
        assert r.status_code == 302 and "/login" not in r.headers["Location"]   # vào được, không bị trả về trang đăng nhập


def test_old_dotted_gmail_is_migrated(app):
    with app.app_context():
        db = get_db()
        db.execute("INSERT INTO users(email, password_hash, created_at) VALUES ('x.y@gmail.com','h',0)")
        db.commit()
        from app.db import init_db
        init_db(); db.commit()
        assert db.execute("SELECT email FROM users").fetchone()["email"] == "xy@gmail.com"