"""Chuỗi băm (hash chain) chống sửa/xóa cho audit_log và change_log."""
import hashlib
import json


def audit_payload(ts, event, username, ip, detail, prev):
    return json.dumps([ts, event, username, ip, detail, prev], ensure_ascii=False)


def change_payload(ts, actor, target, entity, entity_id, action, fields, blob, ip, device, prev):
    return json.dumps([float(ts), actor, target, entity, str(entity_id), action, fields,
                       bytes(blob).hex() if blob is not None else "", ip, device, prev], ensure_ascii=False)


def sha(payload):
    return hashlib.sha256(payload.encode()).hexdigest()


def verify_chain(conn):
    """Kiểm tra audit_log. Trả (hợp lệ, id dòng lỗi đầu tiên)."""
    prev = "0" * 64
    for r in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        p = audit_payload(r["ts"], r["event"], r["username"], r["ip"], r["detail"], prev)
        if r["prev_hash"] != prev or sha(p) != r["hash"]:
            return False, r["id"]
        prev = r["hash"]
    return True, None


def verify_change_chain(conn):
    """Kiểm tra change_log (nhật ký thay đổi dữ liệu)."""
    prev = "0" * 64
    for r in conn.execute("SELECT * FROM change_log ORDER BY id"):
        p = change_payload(r["ts"], r["actor_name"], r["target_name"], r["entity"], r["entity_id"],
                           r["action"], r["fields"], r["changes_enc"], r["ip"], r["device"], prev)
        if r["prev_hash"] != prev or sha(p) != r["hash"]:
            return False, r["id"]
        prev = r["hash"]
    return True, None
