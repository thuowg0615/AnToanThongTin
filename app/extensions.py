from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# Giới hạn số lần thử theo IP (lưu trong bộ nhớ; production nên dùng Redis)
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")
