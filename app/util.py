"""Tiện ích: nhận diện thiết bị, định dạng giờ Việt Nam, tính điểm."""
import re
from datetime import datetime, timedelta, timezone

VN = timezone(timedelta(hours=7))
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$")
PHONE_RE = re.compile(r"^[0-9+\-\s]{8,20}$")


def device_label(ua) -> str:
    ua = ua or ""
    if not ua:
        return "Không rõ"
    low = ua.lower()
    browser = ("Edge" if "edg/" in low else "Opera" if "opr/" in low else "Chrome" if "chrome/" in low
               else "Firefox" if "firefox/" in low else "Safari" if "safari/" in low
               else "curl" if "curl" in low else "Python" if "python" in low
               else "Test client" if "werkzeug" in low else "Trình duyệt khác")
    os_ = ("Windows" if "windows" in low else "Android" if "android" in low
           else "iOS" if ("iphone" in low or "ipad" in low) else "macOS" if "mac os" in low
           else "Linux" if "linux" in low else "")
    return f"{browser}/{os_}" if os_ else browser


def vn_time(v) -> str:
    """Nhận epoch (số) hoặc chuỗi ISO (UTC) và trả về giờ Việt Nam dd/mm/yyyy HH:MM:SS."""
    if v in (None, ""):
        return "-"
    try:
        dt = datetime.fromisoformat(v).astimezone(VN) if isinstance(v, str) else datetime.fromtimestamp(float(v), VN)
    except (ValueError, OverflowError):
        return str(v)
    return dt.strftime("%d/%m/%Y %H:%M:%S")


def parse_score(text):
    try:
        x = float(str(text).replace(",", ".").strip())
    except ValueError:
        return None
    return round(x, 1) if 0 <= x <= 10 else None


def letter(x: float) -> str:
    return "A" if x >= 8.5 else "B" if x >= 7.0 else "C" if x >= 5.5 else "D" if x >= 4.0 else "F"


def gpa(pairs):
    """pairs = [(score, credits)] -> điểm trung bình có trọng số tín chỉ (thang 10)."""
    tc = sum(c for _, c in pairs)
    return round(sum(s * c for s, c in pairs) / tc, 2) if tc else None
