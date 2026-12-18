import base64, os, re, sys
import pyotp, pytest
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from app import create_app

T0 = 1_800_000_010          # thời điểm giả lập (đầu một time-step + 10s)
PW = "Mat-khau-Rat-Dai-2026!"


class Clock:
    def __init__(self): self.t = T0
    def __call__(self): return self.t
    def advance(self, s): self.t += s


@pytest.fixture
def ctx(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "t.db"),
        "AUDIT_FILE": str(tmp_path / "audit.log"),
        "SECRET_KEY": "test-secret",
        "MFA_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(),
        "RECOVERY_PEPPER": base64.b64encode(os.urandom(32)).decode(),
    })
    clock = Clock()
    app.clock = clock
    return app, clock


def token(client, path):
    html = client.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1), html


def post(client, path, data, page=None):
    tok, _ = token(client, page or path)
    return client.post(path, data={**data, "csrf_token": tok})


def register(client, user="alice", pw=PW):
    return post(client, "/register", {"username": user, "password": pw, "full_name": user.title() + " Nguyen",
                                      "student_code": "SV" + user.upper(), "email": f"{user}@example.edu"})


def login_pw(client, user="alice", pw=PW):
    return post(client, "/login", {"username": user, "password": pw})


def enroll(client, clock, user="alice"):
    """Đăng ký + đăng nhập bước 1 + quét QR (đọc secret) + xác nhận mã. Trả (secret, recovery_codes)."""
    register(client, user)
    login_pw(client, user)
    _, html = token(client, "/mfa/setup")
    secret = re.search(r"<code>([A-Z2-7]+)</code>", html).group(1)
    r = post(client, "/mfa/setup", {"code": pyotp.TOTP(secret).at(clock())})
    codes = re.findall(r"[A-Z2-9]{5}-[A-Z2-9]{5}", r.get_data(as_text=True))
    return secret, codes


def totp(secret, t):
    return pyotp.TOTP(secret).at(t)
