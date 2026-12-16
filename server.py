import argparse
import http.server
import socketserver
import json
import os
import re
import string
import sys
import base64
import hashlib
import secrets
import threading
import time
import html
from datetime import date, datetime
from http.cookies import SimpleCookie
from urllib.parse import urlparse, parse_qs

if sys.version_info < (3, 7):
    sys.exit("This server requires Python 3.7 or newer.")

# طباعة النصوص العربية دون أخطاء على أي نظام (مثل نافذة Windows القديمة)
for stream in (sys.stdout, sys.stderr):
    try:
        stream.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass

# تشغيل الخادم من مجلده دائماً حتى تُحفظ البيانات في مكان واحد مهما كان مكان تنفيذ الأمر
os.chdir(os.path.dirname(os.path.abspath(__file__)))

parser = argparse.ArgumentParser(description="Document Wallet server")
parser.add_argument("--dev", action="store_true", help="testing mode: show verification codes on screen")
parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8083)))
parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"),
                    help="use 0.0.0.0 to allow other devices on the network")
ARGS = parser.parse_args()

PORT = ARGS.port
HOST = ARGS.host
DOCUMENTS_FILE = "documents.json"
USERS_FILE = "users.json"
SHARES_FILE = "shares.json"
UPLOAD_DIR = "uploads"

# تفعيل خاصية Secure للكوكي عند التشغيل خلف HTTPS
COOKIE_SECURE = os.environ.get("COOKIE_SECURE") == "1"

# وضع الاختبار: إظهار أكواد التحقق على الشاشة بدلاً من إرسال SMS (لا تفعّله على الخادم الحقيقي)
DEV_MODE = ARGS.dev or os.environ.get("DEV_MODE") == "1"

# الملفات الثابتة المسموح بعرضها فقط (لا يتم عرض ملفات البيانات أو الكود)
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/index.css": ("index.css", "text/css; charset=utf-8"),
}

# أنواع المستندات الأساسية (المفتاح -> الاسم والرمز)
BUILTIN_DOCS = {
    "birth": ("شهادة ميلاد", "BTH-01"),
    "license": ("رخصة قيادة", "DRV-02"),
    "permit": ("تصريح ممغنط", "MGP-03"),
    "passport": ("جواز سفر", "PAS-04"),
    "identity": ("هوية شخصية", "NID-05"),
}

# حدود الحجم والعدد
MAX_DOC_SIZE = 5 * 1024 * 1024
MAX_AVATAR_SIZE = 2 * 1024 * 1024
MAX_BODY_SIZE = 8 * 1024 * 1024  # يشمل زيادة حجم ترميز base64
MAX_FILES_PER_DOC = 10
MAX_CUSTOM_DOCS = 30

# مدة الجلسة وإعدادات أكواد التحقق ومحاولات الدخول
SESSION_TTL = 12 * 60 * 60
OTP_TTL = 5 * 60
OTP_MAX_ATTEMPTS = 5
OTP_RESEND_SECONDS = 60
LOGIN_MAX_FAILURES = 5
# حد أعلى لعنوان IP لأن عدة مستخدمين قد يتشاركون نفس العنوان (منزل أو شركة)
IP_MAX_FAILURES = 20
LOGIN_LOCK_SECONDS = 15 * 60
RESET_LOCK_SECONDS = 60 * 60
RESET_MAX_REQUESTS_PER_HOUR = 3
MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 128

# مدد روابط المشاركة المسموح بها (بالساعات)
SHARE_DURATIONS = {1, 24, 168}

# الجلسات النشطة (التوكن -> الهاتف وتاريخ الانتهاء)
sessions = {}

# أكواد الـ 2FA وأكواد استعادة كلمة المرور النشطة (الهاتف -> الكود وتاريخ الانتهاء وعدد المحاولات)
pending_2fa = {}
pending_reset = {}

# محاولات الدخول الفاشلة (الهاتف أو IP -> العدد ووقت انتهاء القفل)
login_failures = {}

# أوقات طلبات رمز الاستعادة لكل رقم (مسجل أو غير مسجل) لتحديد عدد الطلبات
reset_requests = {}

# قفل لعمليات الكتابة حتى لا تتداخل الطلبات المتزامنة عند تعديل ملفات JSON
data_lock = threading.Lock()

# ترويسات أمان تُرسل مع كل رد (منع عرض الموقع داخل iframe ومنع تخمين نوع الملف)
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
}

# سياسة المحتوى للصفحة الرئيسية: السماح فقط بملفات الموقع ومكتبة اختيار الدولة
PAGE_CSP = ("default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
            "img-src 'self' data: https://cdnjs.cloudflare.com; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

# التأكد من وجود مجلد الرفع وملفات البيانات
if not os.path.exists(UPLOAD_DIR):
    os.makedirs(UPLOAD_DIR)

for data_file in (DOCUMENTS_FILE, USERS_FILE, SHARES_FILE):
    if not os.path.exists(data_file):
        with open(data_file, "w", encoding="utf-8") as f:
            json.dump({}, f)


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(path, data):
    tmp_path = path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=4)
    os.replace(tmp_path, path)


def hash_password(password, salt=None):
    """توليد هاش آمن لتشفير كلمة المرور مع Salt"""
    if not salt:
        salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
    return f"{salt}${pwd_hash}"


def verify_password(stored_password, provided_password):
    """التحقق من صحة كلمة المرور المدخلة مقارنة بالمخزنة"""
    if not stored_password or '$' not in stored_password or not isinstance(provided_password, str):
        return False
    if len(provided_password) > MAX_PASSWORD_LENGTH:
        return False
    salt, _ = stored_password.split('$', 1)
    return secrets.compare_digest(stored_password, hash_password(provided_password, salt))


def migrate_data():
    """تشفير كلمات المرور القديمة وتحويل المستندات القديمة (ملف واحد) إلى قائمة ملفات"""
    users = load_json(USERS_FILE)
    changed = False
    for user in users.values():
        pwd = user.get("password", "")
        if pwd and '$' not in pwd:
            user["password"] = hash_password(pwd)
            changed = True
    if changed:
        save_json(USERS_FILE, users)
        print("تم تشفير كلمات المرور القديمة المخزنة كنص صريح.")

    all_docs = load_json(DOCUMENTS_FILE)
    changed = False
    for user_docs in all_docs.values():
        for entry in user_docs.values():
            if "file" in entry:
                entry["files"] = [{"id": secrets.token_hex(6), "file": entry.pop("file"), "type": entry.pop("type")}]
                changed = True
    if changed:
        save_json(DOCUMENTS_FILE, all_docs)


def detect_file_type(data):
    """التعرف على نوع الملف من محتواه الفعلي وليس من اسمه"""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png", "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg", "jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp", "webp"
    if data.startswith(b"%PDF-"):
        return "application/pdf", "pdf"
    return None, None


EXTENSIONS = {"image/png": "png", "image/jpeg": "jpg", "image/webp": "webp", "application/pdf": "pdf"}


def decode_data_url(data_url):
    """فك ترميز Data URL وإرجاع البايتات أو None عند الخطأ"""
    if not isinstance(data_url, str) or "," not in data_url:
        return None
    try:
        return base64.b64decode(data_url.split(",", 1)[1], validate=True)
    except Exception:
        return None


def clean_text(value, max_length):
    return value.strip()[:max_length] if isinstance(value, str) else ""


def clean_date(value):
    """إرجاع التاريخ بصيغة YYYY-MM-DD أو نص فارغ، و None إذا كانت الصيغة خاطئة"""
    if not value:
        return ""
    try:
        return date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        return None


def clean_country(value):
    if not value:
        return ""
    if isinstance(value, str) and len(value) == 2 and value.isalpha():
        return value.lower()
    return None


def check_new_password(password):
    """إرجاع رسالة خطأ إذا كانت كلمة المرور الجديدة غير مقبولة"""
    if not isinstance(password, str) or len(password) < MIN_PASSWORD_LENGTH:
        return f"كلمة المرور يجب أن تكون {MIN_PASSWORD_LENGTH} أحرف على الأقل"
    if len(password) > MAX_PASSWORD_LENGTH:
        return f"كلمة المرور يجب ألا تزيد عن {MAX_PASSWORD_LENGTH} حرفاً"
    # نفس الشروط المعروضة في قائمة التحقق أسفل حقل كلمة المرور في الواجهة
    rules = [
        (any("A" <= c <= "Z" for c in password), "حرفاً إنجليزياً كبيراً (A-Z)"),
        (any("a" <= c <= "z" for c in password), "حرفاً إنجليزياً صغيراً (a-z)"),
        (any(c.isdigit() for c in password), "رقماً (0-9)"),
        (any(c in string.punctuation for c in password), "رمزاً خاصاً مثل ! @ # $ %"),
    ]
    missing = [label for ok, label in rules if not ok]
    if missing:
        return "كلمة المرور يجب أن تحتوي على: " + "، ".join(missing)
    return None


def is_locked(key):
    entry = login_failures.get(key)
    return bool(entry and entry["locked_until"] > time.time())


def record_failure(key, lock_seconds=LOGIN_LOCK_SECONDS):
    entry = login_failures.setdefault(key, {"count": 0, "locked_until": 0})
    entry["count"] += 1
    max_failures = IP_MAX_FAILURES if key.startswith("ip:") else LOGIN_MAX_FAILURES
    if entry["count"] >= max_failures:
        entry["locked_until"] = time.time() + lock_seconds
        entry["count"] = 0


def issue_otp(store, phone, label):
    """توليد كود من 6 أرقام وطباعته في الـ Terminal كبديل لإرسال رسالة SMS حقيقية"""
    code = "".join(str(secrets.randbelow(10)) for _ in range(6))
    store[phone] = {"code": code, "expires": time.time() + OTP_TTL, "attempts": 0, "sent": time.time()}
    print(f"\n========================================")
    print(f" [{label}] Verification code for {phone}: {code}")
    print(f"========================================\n", flush=True)
    return code


def check_otp(store, phone, code):
    """التحقق من الكود وإرجاع رسالة خطأ أو None عند النجاح"""
    pending = store.get(phone) if isinstance(phone, str) else None

    if not pending or pending["expires"] < time.time():
        store.pop(phone, None)
        return "انتهت صلاحية رمز التحقق، يرجى طلب رمز جديد"

    if not isinstance(code, str) or not secrets.compare_digest(pending["code"], code):
        pending["attempts"] += 1
        if pending["attempts"] >= OTP_MAX_ATTEMPTS:
            del store[phone]
            return "تجاوزت عدد المحاولات المسموح بها، يرجى طلب رمز جديد"
        return f"رمز التحقق غير صحيح، المحاولات المتبقية: {OTP_MAX_ATTEMPTS - pending['attempts']}"

    del store[phone]
    return None


def doc_title(doc_id, entry):
    if doc_id in BUILTIN_DOCS:
        return BUILTIN_DOCS[doc_id][0]
    return entry.get("title", "مستند")


def load_shares():
    """تحميل روابط المشاركة مع حذف المنتهية منها"""
    now = time.time()
    return {token: s for token, s in load_json(SHARES_FILE).items() if s["expires"] > now}


def remove_upload(file_name):
    if not file_name or os.path.basename(file_name) != file_name:
        return
    try:
        os.remove(os.path.join(UPLOAD_DIR, file_name))
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"Error deleting file: {e}")


def revoke_shares(phone, doc_id=None):
    shares = load_shares()
    kept = {t: s for t, s in shares.items()
            if not (s["phone"] == phone and (doc_id is None or s["docId"] == doc_id))}
    if len(kept) != len(shares):
        save_json(SHARES_FILE, kept)


class CustomHandler(http.server.BaseHTTPRequestHandler):
    def send_json(self, status, payload, headers=None):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for name, value in {**SECURITY_HEADERS, **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def send_error_json(self, status, message):
        self.send_json(status, {"error": message})

    def send_html(self, status, content):
        body = content.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(body)

    def session_cookie(self, token, max_age):
        cookie = f"session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={max_age}"
        if COOKIE_SECURE or self.behind_https_proxy():
            cookie += "; Secure"
        return cookie

    def get_session_token(self):
        cookie = SimpleCookie(self.headers.get('Cookie', ''))
        return cookie["session"].value if "session" in cookie else None

    def current_user(self):
        """إرجاع رقم هاتف المستخدم المسجل في الجلسة الحالية أو None"""
        token = self.get_session_token()
        session = sessions.get(token) if token else None
        if not session:
            return None
        if session["expires"] < time.time():
            del sessions[token]
            return None
        return session["phone"]

    def from_local_proxy(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    def behind_https_proxy(self):
        return self.from_local_proxy() and self.headers.get('X-Forwarded-Proto') == 'https'

    def client_ip(self):
        # خلف نفق Cloudflare تأتي كل الطلبات من 127.0.0.1، فنستخدم عنوان الزائر الحقيقي
        if self.from_local_proxy() and self.headers.get('CF-Connecting-IP'):
            return self.headers['CF-Connecting-IP']
        return self.client_address[0]

    def log_message(self, format, *args):
        # إخفاء رموز روابط المشاركة من السجل لأنها تعمل ككلمات مرور
        message = re.sub(r"/share/[^ /]+", "/share/***", format % args)
        sys.stderr.write(f"{self.address_string()} - {message}\n")

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ConnectionResetError, BrokenPipeError):
            pass

    def do_POST(self):
        try:
            content_length = int(self.headers.get('Content-Length', 0))
        except ValueError:
            content_length = -1
        if content_length < 0:
            self.send_error_json(400, "بيانات الطلب غير صالحة")
            return
        if content_length > MAX_BODY_SIZE:
            self.send_error_json(413, "حجم الطلب كبير جداً")
            return
        if not self.headers.get('Content-Type', '').startswith('application/json'):
            self.send_error_json(415, "يجب إرسال البيانات بصيغة JSON")
            return

        body = self.rfile.read(content_length)
        try:
            data = json.loads(body.decode('utf-8'))
            if not isinstance(data, dict):
                raise ValueError
        except Exception:
            self.send_error_json(400, "بيانات الطلب غير صالحة")
            return

        public_routes = {
            '/api/register': self.handle_register,
            '/api/login': self.handle_login,
            '/api/verify-2fa': self.handle_verify_2fa,
            '/api/logout': self.handle_logout,
            '/api/forgot-password': self.handle_forgot_password,
            '/api/reset-password': self.handle_reset_password,
        }
        private_routes = {
            '/api/update-profile': self.handle_update_profile,
            '/api/documents/save': self.handle_save_document,
            '/api/documents/delete': self.handle_delete_document,
            '/api/upload': self.handle_upload,
            '/api/delete-file': self.handle_delete_file,
            '/api/share': self.handle_share,
            '/api/share/revoke': self.handle_revoke_share,
        }

        try:
            with data_lock:
                if self.path in public_routes:
                    public_routes[self.path](data)
                elif self.path in private_routes:
                    phone = self.current_user()
                    if not phone:
                        self.send_error_json(401, "يجب تسجيل الدخول أولاً")
                        return
                    private_routes[self.path](phone, data)
                else:
                    self.send_error_json(404, "المسار غير موجود")
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            print(f"Error handling {self.path}: {e!r}", flush=True)
            self.send_error_json(400, "بيانات الطلب غير صالحة")

    # 1. تسجيل حساب جديد
    def handle_register(self, data):
        phone = data.get('phone')
        password = data.get('password')

        if not isinstance(phone, str) or not phone.startswith('+') or not phone[1:].isdigit() or not 7 <= len(phone) <= 16:
            self.send_error_json(400, "رقم الهاتف غير صالح")
            return
        password_error = check_new_password(password)
        if password_error:
            self.send_error_json(400, password_error)
            return

        users = load_json(USERS_FILE)
        if phone in users:
            self.send_error_json(400, "المستخدم مسجل مسبقاً")
            return

        users[phone] = {"password": hash_password(password), "name": "مستخدم جديد", "avatar": ""}
        save_json(USERS_FILE, users)
        self.send_json(200, {"success": True})

    # 2. خطوة تسجيل الدخول الأولى (التحقق من الهاتف والباسورد وإرسال كود 2FA)
    def handle_login(self, data):
        phone = data.get('phone')
        password = data.get('password')
        ip_key = f"ip:{self.client_ip()}"
        phone_key = f"phone:{phone}"

        if is_locked(ip_key) or is_locked(phone_key):
            self.send_error_json(429, "محاولات كثيرة فاشلة، يرجى المحاولة بعد 15 دقيقة")
            return

        users = load_json(USERS_FILE)
        if not isinstance(phone, str) or phone not in users or not verify_password(users[phone].get("password"), password):
            record_failure(ip_key)
            record_failure(phone_key)
            self.send_error_json(401, "رقم الهاتف أو كلمة المرور غير صحيحة")
            return

        login_failures.pop(phone_key, None)
        code = issue_otp(pending_2fa, phone, "2FA CODE")
        response = {"requires_2fa": True, "phone": phone}
        if DEV_MODE:
            response["devCode"] = code
        self.send_json(200, response)

    # 3. خطوة التحقق من الـ 2FA وإنشاء الجلسة
    def handle_verify_2fa(self, data):
        phone = data.get('phone')
        error = check_otp(pending_2fa, phone, data.get('code'))
        if error:
            # الأكواد الخاطئة تُحسب ضمن محاولات الدخول الفاشلة للرقم
            if isinstance(phone, str):
                record_failure(f"phone:{phone}")
            self.send_error_json(401, error)
            return

        token = secrets.token_urlsafe(32)
        sessions[token] = {"phone": phone, "expires": time.time() + SESSION_TTL}
        self.send_json(200, {"success": True, "phone": phone},
                       {"Set-Cookie": self.session_cookie(token, SESSION_TTL)})

    # 4. تسجيل الخروج وإلغاء الجلسة
    def handle_logout(self, data):
        token = self.get_session_token()
        if token:
            sessions.pop(token, None)
        self.send_json(200, {"success": True}, {"Set-Cookie": self.session_cookie("", 0)})

    # 5. طلب رمز استعادة كلمة المرور
    def handle_forgot_password(self, data):
        phone = data.get('phone')
        if not isinstance(phone, str):
            self.send_error_json(400, "رقم الهاتف غير صالح")
            return

        if is_locked(f"ip:{self.client_ip()}") or is_locked(f"reset:{phone}"):
            self.send_error_json(429, "محاولات كثيرة، يرجى المحاولة بعد ساعة")
            return

        # حدود الطلبات تُطبق على كل الأرقام بنفس الطريقة حتى لا نكشف الأرقام المسجلة
        now = time.time()
        times = [t for t in reset_requests.get(phone, []) if now - t < 3600]
        if times and now - times[-1] < OTP_RESEND_SECONDS:
            self.send_error_json(429, "يرجى الانتظار دقيقة قبل طلب رمز جديد")
            return
        if len(times) >= RESET_MAX_REQUESTS_PER_HOUR:
            self.send_error_json(429, "تجاوزت عدد الطلبات المسموح بها، يرجى المحاولة بعد ساعة")
            return
        times.append(now)
        reset_requests[phone] = times

        response = {"success": True}
        if phone in load_json(USERS_FILE):
            code = issue_otp(pending_reset, phone, "RESET CODE")
            if DEV_MODE:
                response["devCode"] = code

        # نفس الرد دائماً حتى لا نكشف الأرقام المسجلة (إلا في وضع الاختبار)
        self.send_json(200, response)

    # 6. تعيين كلمة مرور جديدة باستخدام رمز الاستعادة
    def handle_reset_password(self, data):
        phone = data.get('phone')
        password = data.get('password')
        ip_key = f"ip:{self.client_ip()}"
        reset_key = f"reset:{phone}"

        if not isinstance(phone, str):
            self.send_error_json(400, "رقم الهاتف غير صالح")
            return
        if is_locked(ip_key) or is_locked(reset_key):
            self.send_error_json(429, "محاولات كثيرة، يرجى المحاولة بعد ساعة")
            return
        password_error = check_new_password(password)
        if password_error:
            self.send_error_json(400, password_error)
            return

        error = check_otp(pending_reset, phone, data.get('code'))
        if error:
            # عداد المحاولات الخاطئة مستقل عن الرمز، فطلب رمز جديد لا يعيد تصفيره
            record_failure(reset_key, RESET_LOCK_SECONDS)
            record_failure(ip_key, RESET_LOCK_SECONDS)
            self.send_error_json(401, error)
            return

        users = load_json(USERS_FILE)
        if phone not in users:
            self.send_error_json(404, "المستخدم غير موجود")
            return

        users[phone]["password"] = hash_password(password)
        save_json(USERS_FILE, users)

        # إنهاء جميع الجلسات القديمة وفك القفل عن الحساب
        for token in [t for t, s in sessions.items() if s["phone"] == phone]:
            del sessions[token]
        login_failures.pop(f"phone:{phone}", None)
        login_failures.pop(reset_key, None)
        reset_requests.pop(phone, None)

        self.send_json(200, {"success": True})

    # 7. تحديث الملف الشخصي
    def handle_update_profile(self, phone, data):
        name = data.get('name')
        password = data.get('password')
        current_password = data.get('currentPassword')
        avatar = data.get('avatar')

        users = load_json(USERS_FILE)
        user = users.get(phone)
        if not user:
            self.send_error_json(404, "المستخدم غير موجود")
            return

        if password:
            if not verify_password(user.get("password"), current_password):
                self.send_error_json(403, "كلمة المرور الحالية غير صحيحة")
                return
            password_error = check_new_password(password)
            if password_error:
                self.send_error_json(400, password_error)
                return

        new_avatar = None
        if avatar:
            avatar_bytes = decode_data_url(avatar)
            mime, _ = detect_file_type(avatar_bytes or b"")
            if not avatar_bytes or not mime or not mime.startswith("image/"):
                self.send_error_json(400, "الصورة الشخصية يجب أن تكون بصيغة PNG أو JPG أو WEBP")
                return
            if len(avatar_bytes) > MAX_AVATAR_SIZE:
                self.send_error_json(400, "حجم الصورة الشخصية يجب أن يكون أقل من 2MB")
                return
            # إعادة بناء الـ Data URL بأنفسنا لضمان سلامته
            new_avatar = f"data:{mime};base64,{base64.b64encode(avatar_bytes).decode('ascii')}"

        if isinstance(name, str):
            user["name"] = name.strip()[:100]
        if password:
            user["password"] = hash_password(password)
        if new_avatar is not None:
            user["avatar"] = new_avatar

        save_json(USERS_FILE, users)
        self.send_json(200, {"success": True, "user": {"name": user["name"], "avatar": user["avatar"]}})

    # 8. إنشاء مستند مخصص أو تعديل بيانات مستند
    def handle_save_document(self, phone, data):
        doc_id = data.get('docId')
        title = clean_text(data.get('title'), 60)
        issue_date = clean_date(data.get('issueDate'))
        expiry_date = clean_date(data.get('expiryDate'))
        country = clean_country(data.get('country'))

        if issue_date is None or expiry_date is None:
            self.send_error_json(400, "صيغة التاريخ غير صحيحة")
            return
        if issue_date and expiry_date and expiry_date < issue_date:
            self.send_error_json(400, "تاريخ الانتهاء يجب أن يكون بعد تاريخ الإصدار")
            return
        if country is None:
            self.send_error_json(400, "الدولة غير صالحة")
            return

        all_docs = load_json(DOCUMENTS_FILE)
        user_docs = all_docs.setdefault(phone, {})

        if not doc_id:
            if not title:
                self.send_error_json(400, "يرجى إدخال اسم المستند")
                return
            if sum(1 for e in user_docs.values() if e.get("custom")) >= MAX_CUSTOM_DOCS:
                self.send_error_json(400, f"لا يمكن إضافة أكثر من {MAX_CUSTOM_DOCS} مستنداً مخصصاً")
                return
            doc_id = f"c_{secrets.token_hex(6)}"
            user_docs[doc_id] = {"custom": True, "title": title, "files": []}
        elif doc_id in BUILTIN_DOCS:
            user_docs.setdefault(doc_id, {"files": []})
        elif doc_id not in user_docs:
            self.send_error_json(404, "المستند غير موجود")
            return

        entry = user_docs[doc_id]
        if entry.get("custom") and title:
            entry["title"] = title
        entry["number"] = clean_text(data.get('number'), 50)
        entry["issueDate"] = issue_date
        entry["expiryDate"] = expiry_date
        entry["country"] = country

        save_json(DOCUMENTS_FILE, all_docs)
        self.send_json(200, {"success": True, "docId": doc_id})

    # 9. حذف مستند مخصص بالكامل أو إفراغ مستند أساسي
    def handle_delete_document(self, phone, data):
        doc_id = data.get('docId')
        all_docs = load_json(DOCUMENTS_FILE)
        user_docs = all_docs.get(phone, {})

        if doc_id in user_docs:
            entry = user_docs.pop(doc_id)
            save_json(DOCUMENTS_FILE, all_docs)
            for f in entry.get("files", []):
                remove_upload(f.get("file"))
            revoke_shares(phone, doc_id)

        self.send_json(200, {"success": True})

    # 10. رفع ملف (صفحة) جديد للمستند
    def handle_upload(self, phone, data):
        doc_id = data.get('docId')
        file_bytes = decode_data_url(data.get('fileData'))

        all_docs = load_json(DOCUMENTS_FILE)
        user_docs = all_docs.setdefault(phone, {})

        if not file_bytes or (doc_id not in BUILTIN_DOCS and doc_id not in user_docs):
            self.send_error_json(400, "بيانات الرفع غير صالحة")
            return
        if len(file_bytes) > MAX_DOC_SIZE:
            self.send_error_json(400, "حجم الملف يجب أن يكون أقل من 5MB")
            return

        mime, ext = detect_file_type(file_bytes)
        if not mime:
            self.send_error_json(400, "نوع الملف غير مدعوم، المسموح: PNG أو JPG أو WEBP أو PDF")
            return

        entry = user_docs.setdefault(doc_id, {"files": []})
        files = entry.setdefault("files", [])
        if len(files) >= MAX_FILES_PER_DOC:
            self.send_error_json(400, f"لا يمكن رفع أكثر من {MAX_FILES_PER_DOC} ملفات للمستند الواحد")
            return

        # اسم عشوائي للملف بدلاً من الاسم الذي أرسله المستخدم
        file_name = f"{secrets.token_hex(16)}.{ext}"
        with open(os.path.join(UPLOAD_DIR, file_name), "wb") as f:
            f.write(file_bytes)

        files.append({"id": secrets.token_hex(6), "file": file_name, "type": mime})
        save_json(DOCUMENTS_FILE, all_docs)
        self.send_json(200, {"success": True})

    # 11. حذف ملف (صفحة) واحد من المستند
    def handle_delete_file(self, phone, data):
        doc_id = data.get('docId')
        file_id = data.get('fileId')
        all_docs = load_json(DOCUMENTS_FILE)
        entry = all_docs.get(phone, {}).get(doc_id)

        if entry:
            files = entry.get("files", [])
            match = next((f for f in files if f["id"] == file_id), None)
            if match:
                files.remove(match)
                save_json(DOCUMENTS_FILE, all_docs)
                remove_upload(match["file"])

        self.send_json(200, {"success": True})

    # 12. إنشاء رابط مشاركة مؤقت للمستند
    def handle_share(self, phone, data):
        doc_id = data.get('docId')
        hours = data.get('hours')
        entry = load_json(DOCUMENTS_FILE).get(phone, {}).get(doc_id)

        if not entry or not entry.get("files"):
            self.send_error_json(400, "لا يمكن مشاركة مستند بدون ملفات")
            return
        if hours not in SHARE_DURATIONS:
            self.send_error_json(400, "مدة المشاركة غير صالحة")
            return

        token = secrets.token_urlsafe(24)
        expires = time.time() + hours * 3600
        shares = load_shares()
        shares[token] = {"phone": phone, "docId": doc_id, "expires": expires}
        save_json(SHARES_FILE, shares)
        self.send_json(200, {"success": True, "url": f"/share/{token}", "expires": int(expires * 1000)})

    # 13. إلغاء جميع روابط المشاركة للمستند
    def handle_revoke_share(self, phone, data):
        revoke_shares(phone, data.get('docId'))
        self.send_json(200, {"success": True})

    def do_GET(self):
        try:
            self.handle_get()
        except (ConnectionResetError, BrokenPipeError):
            pass
        except Exception as e:
            print(f"Error handling GET: {e!r}", flush=True)
            self.send_error_json(400, "طلب غير صالح")

    def handle_get(self):
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query_params = parse_qs(parsed_url.query)

        if path in STATIC_FILES:
            file_name, content_type = STATIC_FILES[path]
            self.send_static(file_name, content_type)
            return

        if path.startswith('/share/'):
            self.handle_shared(path)
            return

        if not path.startswith('/api/'):
            self.send_error_json(404, "الصفحة غير موجودة")
            return

        phone = self.current_user()

        # فحص الجلسة عند فتح الصفحة: رد عادي بدلاً من خطأ إذا لم يكن المستخدم مسجلاً
        if path == '/api/me' and not phone:
            self.send_json(200, {"loggedIn": False})
            return

        if not phone:
            self.send_error_json(401, "يجب تسجيل الدخول أولاً")
            return

        if path == '/api/me':
            user = load_json(USERS_FILE).get(phone, {})
            self.send_json(200, {"phone": phone, "name": user.get("name", "مستخدم"), "avatar": user.get("avatar", "")})

        elif path == '/api/documents':
            self.send_json(200, {"documents": self.list_documents(phone)})

        elif path == '/api/file':
            doc_id = query_params.get('doc', [None])[0]
            file_id = query_params.get('file', [None])[0]
            download = query_params.get('download', [None])[0] == '1'
            entry = load_json(DOCUMENTS_FILE).get(phone, {}).get(doc_id) or {}
            files = entry.get("files", [])
            match = next((f for f in files if f["id"] == file_id), None)
            if not match:
                self.send_error_json(404, "الملف غير موجود")
                return
            index = files.index(match) + 1
            download_name = f"{doc_id}-{index}.{EXTENSIONS[match['type']]}" if download else None
            self.send_upload(match["file"], match["type"], download_name)

        else:
            self.send_error_json(404, "المسار غير موجود")

    def list_documents(self, phone):
        """قائمة المستندات الأساسية ثم المخصصة مع بياناتها وروابط ملفاتها"""
        user_docs = load_json(DOCUMENTS_FILE).get(phone, {})
        shared_ids = {s["docId"] for s in load_shares().values() if s["phone"] == phone}

        ids = list(BUILTIN_DOCS) + [d for d in user_docs if d not in BUILTIN_DOCS]
        result = []
        for doc_id in ids:
            entry = user_docs.get(doc_id, {})
            result.append({
                "id": doc_id,
                "title": doc_title(doc_id, entry),
                "code": BUILTIN_DOCS[doc_id][1] if doc_id in BUILTIN_DOCS else "",
                "custom": doc_id not in BUILTIN_DOCS,
                "number": entry.get("number", ""),
                "issueDate": entry.get("issueDate", ""),
                "expiryDate": entry.get("expiryDate", ""),
                "country": entry.get("country", ""),
                "shared": doc_id in shared_ids,
                "files": [
                    {"id": f["id"], "type": f["type"], "url": f"/api/file?doc={doc_id}&file={f['id']}"}
                    for f in entry.get("files", [])
                ],
            })
        return result

    # صفحة عامة لعرض المستند المشارك عبر الرابط المؤقت
    def handle_shared(self, path):
        parts = path.strip('/').split('/')  # share/<token> أو share/<token>/<fileId>
        share = load_shares().get(parts[1]) if len(parts) >= 2 else None
        entry = load_json(DOCUMENTS_FILE).get(share["phone"], {}).get(share["docId"]) if share else None

        if not entry:
            self.send_html(404, SHARE_PAGE.format(
                title="الرابط غير صالح",
                body='<p class="note">انتهت صلاحية رابط المشاركة أو تم إلغاؤه.</p>'))
            return

        files = entry.get("files", [])
        token = parts[1]

        if len(parts) == 3:
            match = next((f for f in files if f["id"] == parts[2]), None)
            if not match:
                self.send_error_json(404, "الملف غير موجود")
                return
            self.send_upload(match["file"], match["type"])
            return

        if len(parts) != 2:
            self.send_error_json(404, "الصفحة غير موجودة")
            return

        title = html.escape(doc_title(share["docId"], entry))
        expires = datetime.fromtimestamp(share["expires"]).strftime("%Y-%m-%d %H:%M")
        items = []
        for f in files:
            url = f"/share/{token}/{f['id']}"
            if f["type"] == "application/pdf":
                items.append(f'<a class="pdf" href="{url}" target="_blank" rel="noopener">📑 فتح ملف PDF</a>')
            else:
                items.append(f'<a href="{url}" target="_blank" rel="noopener"><img src="{url}" alt="{title}"></a>')

        details = []
        if entry.get("number"):
            details.append(f"<li>رقم المستند: <b>{html.escape(entry['number'])}</b></li>")
        if entry.get("issueDate"):
            details.append(f"<li>تاريخ الإصدار: <b>{entry['issueDate']}</b></li>")
        if entry.get("expiryDate"):
            details.append(f"<li>تاريخ الانتهاء: <b>{entry['expiryDate']}</b></li>")

        body = (f'<ul class="details">{"".join(details)}</ul>' if details else "") + \
               f'<div class="files">{"".join(items)}</div>' + \
               f'<p class="note">هذا الرابط صالح حتى {expires}</p>'
        self.send_html(200, SHARE_PAGE.format(title=title, body=body))

    def send_static(self, file_name, content_type):
        with open(file_name, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'no-cache')
        self.send_header('Content-Security-Policy', PAGE_CSP)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def send_upload(self, file_name, content_type, download_name=None):
        file_path = os.path.join(UPLOAD_DIR, os.path.basename(file_name))
        if not os.path.exists(file_path):
            self.send_error_json(404, "الملف غير موجود")
            return
        with open(file_path, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(content)))
        self.send_header('Cache-Control', 'private, no-store')
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        if download_name:
            self.send_header('Content-Disposition', f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(content)


SHARE_PAGE = """<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex">
  <title>{title} - محفظة الوثائق</title>
  <style>
    body {{ margin: 0; font-family: system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif; background: #f3f6fa; color: #1d2939; }}
    header {{ background: linear-gradient(130deg, #123b67, #1769aa); color: white; padding: 24px 20px; }}
    header h1 {{ margin: 6px 0 0; font-size: 24px; }}
    main {{ max-width: 900px; margin: auto; padding: 24px 16px; }}
    .details {{ background: white; border: 1px solid #dce3eb; border-radius: 14px; padding: 16px 32px; line-height: 2; }}
    .files {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(260px, 1fr)); gap: 16px; }}
    .files img {{ width: 100%; border-radius: 12px; border: 1px solid #dce3eb; background: white; }}
    .pdf {{ display: block; padding: 40px 12px; text-align: center; background: white; border: 2px dashed #b8c5d5; border-radius: 12px; color: #1769aa; font-weight: bold; text-decoration: none; }}
    .note {{ color: #667085; text-align: center; margin-top: 24px; }}
  </style>
</head>
<body>
  <header><div>🛡️ محفظة الوثائق - مستند مشارك</div><h1>{title}</h1></header>
  <main>{body}</main>
</body>
</html>"""


migrate_data()

# خادم متعدد المهام حتى لا يوقف رفعُ ملف بطيء بقية المستخدمين
socketserver.ThreadingTCPServer.allow_reuse_address = True
socketserver.ThreadingTCPServer.daemon_threads = True
try:
    httpd = socketserver.ThreadingTCPServer((HOST, PORT), CustomHandler)
except OSError as e:
    sys.exit(f"Could not start on port {PORT} ({e}). Is the server already running? "
             f"Try another port: python3 server.py --port 8090")

with httpd:
    print(f"Server running at http://localhost:{PORT}", flush=True)
    if HOST not in ("127.0.0.1", "localhost"):
        print(f"Listening on {HOST}: other devices on the network can reach this server.", flush=True)
    if DEV_MODE:
        print("WARNING: testing mode is on, verification codes are shown on screen. Do not use in production.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
