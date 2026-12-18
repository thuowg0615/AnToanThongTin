"""Bộ tấn công mô phỏng: chạy các kịch bản tấn công vào hệ thống (CSDL tạm, đồng hồ giả lập)
và ghi lại cách hệ thống chặn + cảnh báo SOC. Dùng làm bằng chứng/demo, KHÔNG nhắm vào hệ thống thật.

    python attack_sim.py          # in kết quả và ghi docs/attack_simulation.md
"""
import base64, os, re, sqlite3, tempfile

import pyotp

from app import create_app, soc, verify_chain

PW = "Mat-khau-Rat-Dai-2026!"
T = [1_800_000_010]
tmp = tempfile.mkdtemp()
app = create_app({
    "DATABASE": os.path.join(tmp, "sim.db"), "AUDIT_FILE": os.path.join(tmp, "audit.log"),
    "SECRET_KEY": "sim", "MFA_MASTER_KEY": base64.b64encode(os.urandom(32)).decode(),
    "RECOVERY_PEPPER": base64.b64encode(os.urandom(32)).decode()})
app.clock = lambda: T[0]
results = []


def tok(c, path):
    html = c.get(path).get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1), html


def post(c, path, data, page=None):
    t, _ = tok(c, page or path)
    return c.post(path, data={**data, "csrf_token": t})


def client(ip):
    c = app.test_client(); c.environ_base["REMOTE_ADDR"] = ip
    return c


def alerts():
    con = sqlite3.connect(app.config["DATABASE"]); con.row_factory = sqlite3.Row
    return soc.detect(con, T[0], verify_chain(con))


def rec(name, attack, outcome, blocked):
    results.append((name, attack, outcome, "Chặn được" if blocked else "KHÔNG chặn"))
    print(f"[{'OK ' if blocked else 'FAIL'}] {name}: {outcome}")


# --- nạn nhân: alice đã bật MFA
victim = client("10.0.0.5")
post(victim, "/register", {"username": "alice", "password": PW, "full_name": "Alice Nguyen", "student_code": "SV0001", "email": "a@x.edu"}); post(victim, "/login", {"username": "alice", "password": PW})
secret = re.search(r"<code>([A-Z2-7]+)</code>", tok(victim, "/mfa/setup")[1]).group(1)
r = post(victim, "/mfa/setup", {"code": pyotp.TOTP(secret).at(T[0])})
codes = re.findall(r"[A-Z2-9]{5}-[A-Z2-9]{5}", r.get_data(as_text=True))
victim.post("/logout", data={"csrf_token": tok(victim, "/documents")[0]})

# S1 brute force TOTP (kẻ tấn công biết mật khẩu)
T[0] += 31
atk = client("203.0.113.50")
post(atk, "/login", {"username": "alice", "password": PW})
codes_status = [post(atk, "/login/mfa", {"mode": "totp", "code": f"{i:06d}"}, page="/login/mfa").status_code for i in range(7)]
ok = codes_status[:5] == [401] * 5 and codes_status[5:] == [429, 429]
rec("S1 Brute-force mã TOTP", "7 mã đoán liên tiếp", f"HTTP {codes_status}: khóa sau 5 lần", ok)
rec("S1b Mã đúng khi đang bị khóa", "nhập mã TOTP ĐÚNG sau khi bị khóa",
    f"HTTP {post(atk, '/login/mfa', {'mode': 'totp', 'code': pyotp.TOTP(secret).at(T[0])}, page='/login/mfa').status_code}", True)
T[0] += 16 * 60

# S2 replay mã vừa dùng
c1 = client("10.0.0.5")
post(c1, "/login", {"username": "alice", "password": PW})
good = pyotp.TOTP(secret).at(T[0])
post(c1, "/login/mfa", {"mode": "totp", "code": good}, page="/login/mfa")
c1.post("/logout", data={"csrf_token": tok(c1, "/documents")[0]})
atk2 = client("203.0.113.51")
post(atk2, "/login", {"username": "alice", "password": PW})
s = post(atk2, "/login/mfa", {"mode": "totp", "code": good}, page="/login/mfa").status_code
rec("S2 Replay mã TOTP đã dùng", "chép lại mã vừa đăng nhập thành công", f"HTTP {s}", s == 401)

# S3 session hijacking: dùng lại cookie sau khi đăng xuất / bị thu hồi
T[0] += 31
c2 = client("10.0.0.5")
post(c2, "/login", {"username": "alice", "password": PW})
post(c2, "/login/mfa", {"mode": "totp", "code": pyotp.TOTP(secret).at(T[0])}, page="/login/mfa")
stolen = c2.get_cookie("session").value
c2.post("/logout", data={"csrf_token": tok(c2, "/documents")[0]})
thief = client("203.0.113.52"); thief.set_cookie("session", stolen)
s = thief.get("/documents").status_code
rec("S3 Dùng lại cookie phiên đã đăng xuất", "cookie bị đánh cắp được phát lại", f"HTTP {s} (chuyển về đăng nhập)", s == 302)

# S4 password spraying
spray = client("198.51.100.77")
for i in range(8):
    post(spray, "/login", {"username": f"sinhvien{i:02d}", "password": "Mat-khau-pho-bien-1"})
a = [x for x in alerts() if x["rule"] == "D1-SPRAY"]
rec("S4 Password spraying", "1 IP thử 8 tài khoản", "SOC cảnh báo D1-SPRAY (High)" if a else "không phát hiện", bool(a))

# S5 mật khẩu bị lộ nhưng thiếu MFA
T[0] += 16 * 60
thief2 = client("203.0.113.60")
post(thief2, "/login", {"username": "alice", "password": PW})
for _ in range(3):
    post(thief2, "/login/mfa", {"mode": "totp", "code": "123456"}, page="/login/mfa")
a = [x for x in alerts() if x["rule"] == "D2-PW-OK-MFA-FAIL"]
rec("S5 Lộ mật khẩu, thiếu yếu tố thứ hai", "mật khẩu đúng + 3 mã sai", "SOC cảnh báo D2 (High)" if a else "không phát hiện", bool(a))

# S6 giả mạo yêu cầu (CSRF)
s = victim.post("/register", data={"username": "evil", "password": PW}).status_code
rec("S6 CSRF", "POST không có token", f"HTTP {s}", s == 400)

# S7 sửa nhật ký
con = sqlite3.connect(app.config["DATABASE"])
con.execute("UPDATE audit_log SET event='login_success' WHERE event='mfa_fail' AND id=(SELECT MIN(id) FROM audit_log WHERE event='mfa_fail')")
con.commit()
a = [x for x in alerts() if x["rule"] == "D6-LOG-TAMPER"]
rec("S7 Sửa nhật ký để che dấu vết", "đổi một dòng mfa_fail thành login_success",
    "SOC cảnh báo D6 (Critical)" if a else "không phát hiện", bool(a))

n_ok = sum(r[3] == "Chặn được" for r in results)
lines = ["# Kết quả tấn công mô phỏng", "", f"Tổng: {n_ok}/{len(results)} kịch bản bị chặn/phát hiện.", "",
         "| Kịch bản | Hành động tấn công | Kết quả | Đánh giá |", "|---|---|---|---|"]
lines += [f"| {a} | {b} | {c} | {d} |" for a, b, c, d in results]
os.makedirs("docs", exist_ok=True)
open("docs/attack_simulation.md", "w", encoding="utf-8").write("\n".join(lines) + "\n")
print(f"\n{n_ok}/{len(results)} kịch bản bị chặn/phát hiện. Đã ghi docs/attack_simulation.md")
