python3 - << 'EOF'
import os
from cryptography.hazmat.primitives import serialization

pub_pem_str = open("/root/lic_public.pem", encoding="utf-8").read().strip()

guard_code = f'''import json, time, base64, sqlite3
from cryptography.hazmat.primitives import serialization

PUBLIC_KEY_PEM = """{pub_pem_str}""".encode()
DB_PATH = "/root/panel_shop_bot/panel_shop.db"

def _init_lic_table():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("CREATE TABLE IF NOT EXISTS bot_license (id INTEGER PRIMARY KEY, token TEXT, last_ts INTEGER DEFAULT 0)")
    conn.execute("""CREATE TABLE IF NOT EXISTS issued_licenses (
        bot_id INTEGER PRIMARY KEY,
        bot_username TEXT DEFAULT '',
        admin_id INTEGER DEFAULT 0,
        admin_username TEXT DEFAULT '',
        days INTEGER DEFAULT 30,
        expires_at INTEGER DEFAULT 0,
        license_key TEXT DEFAULT ''
    )""")
    conn.commit()
    conn.close()

def verify_token(token_str: str, current_bot_id: int):
    try:
        token_str = (token_str or "").strip()
        if not token_str.startswith("LIC-"):
            return False, "فرمت کد لایسنس نامعتبر است.", 0
        raw = base64.urlsafe_b64decode(token_str[4:].encode())
        payload, sig = raw.rsplit(b".", 1)
        pub = serialization.load_pem_public_key(PUBLIC_KEY_PEM)
        pub.verify(sig, payload)
        data = json.loads(payload.decode())
        if int(data.get("bot_id", 0)) != int(current_bot_id):
            return False, f"این لایسنس متعلق به ربات دیگری است (شناسه شما: {{current_bot_id}}).", 0
        exp = int(data.get("exp", 0))
        if int(time.time()) > exp:
            return False, "اعتبار لایسنس ماهانه شما به پایان رسیده است.", exp
        return True, "معتبر", exp
    except Exception:
        return False, "کد لایسنس نامعتبر یا دستکاری شده است.", 0

def check_bot_active(current_bot_id: int, main_admin_ids: list):
    _init_lic_table()
    conn = sqlite3.connect(DB_PATH)
    row = conn.execute("SELECT token, last_ts FROM bot_license WHERE id = 1").fetchone()
    now = int(time.time())
    if not row or not row[0]:
        conn.close()
        return False, "لایسنس فعال ثبت نشده است.", 0
    token, last_ts = row[0], int(row[1] or 0)
    if last_ts > 0 and now < (last_ts - 3600):
        conn.close()
        return False, "تغییر غیرمجاز ساعت سرور تشخیص داده شد! لایسنس قفل گردید.", 0
    ok, msg, exp = verify_token(token, current_bot_id)
    if ok and now > last_ts:
        conn.execute("UPDATE bot_license SET last_ts = ? WHERE id = 1", (now,))
        conn.commit()
    conn.close()
    return ok, msg, exp

def save_bot_license(token_str: str, current_bot_id: int):
    ok, msg, exp = verify_token(token_str, current_bot_id)
    if not ok:
        return False, msg, 0
    _init_lic_table()
    conn = sqlite3.connect(DB_PATH)
    conn.execute("INSERT OR REPLACE INTO bot_license (id, token, last_ts) VALUES (1, ?, ?)", (token_str.strip(), int(time.time())))
    conn.commit()
    conn.close()
    return True, "✅ لایسنس با موفقیت فعال شد!", exp
'''
open("/root/panel_shop_bot/license_guard.py", "w", encoding="utf-8").write(guard_code)
EOF

rm -f /root/panel_shop_bot/*.so
echo "*.so" >> /root/panel_shop_bot/.gitignore
pushbot
