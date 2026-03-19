import logging
from flask import request, abort
import time
import json
import re
import hashlib
import requests
import threading
import os
import urllib.parse
import html


# --- [QUAN TRỌNG] XÁC ĐỊNH VỊ TRÍ GỐC CỦA THƯ VIỆN ---
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def setup_waf_logger():
    logger = logging.getLogger('WAF')
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = logging.FileHandler('waf.log', mode='a')
        handler.setFormatter(logging.Formatter('%(asctime)s - %(levelname)s - %(message)s'))
        logger.addHandler(handler)
    return logger


waf_logger = setup_waf_logger()


class Firewall:
    """
    Web Application Firewall (WAF) Middleware cho Flask.
    Phiên bản nâng cấp 2025 - Bảo vệ chống lại OWASP Top 10.
    """

    # --- CẤU HÌNH MẶC ĐỊNH ---
    RATE_LIMIT_COUNT = 100          # Số request tối đa
    RATE_LIMIT_PERIOD = 60          # trong khoảng thời gian (giây)
    SCAN_DETECTION_COUNT = 20       # Số lỗi 404 tối đa
    SCAN_DETECTION_PERIOD = 60      # trong khoảng thời gian (giây)
    BRUTE_FORCE_COUNT = 10          # Số lần login thất bại tối đa
    BRUTE_FORCE_PERIOD = 300        # trong 5 phút

    BLOCKED_COUNTRIES = ['CN', 'RU', 'KP']

    ALLOWED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif', '.pdf', '.docx', '.xlsx'}
    MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10MB

    MAGIC_BYTES = {
        b'\xff\xd8\xff': 'jpg',
        b'\x89PNG\r\n\x1a\n': 'png',
        b'GIF87a': 'gif',
        b'GIF89a': 'gif',
        b'%PDF': 'pdf',
        b'PK\x03\x04': 'docx/xlsx',
    }

    # Các path honeypot thường bị hacker thăm dò
    HONEYPOT_PATHS = [
        '/admin-backup', '/config.php', '/.env', '/wp-admin', '/wp-login.php',
        '/phpmyadmin', '/phpinfo.php', '/.git/config', '/server-status',
        '/actuator', '/debug', '/console', '/elmah.axd', '/trace.axd',
        '/backup.sql', '/database.sql', '/db.sql', '/dump.sql',
    ]

    # Các path được miễn kiểm tra WAF
    EXEMPT_PATHS = ['/waf-dashboard', '/static', '/admin', '/api']

    # Login paths để theo dõi brute-force
    LOGIN_PATHS = ['/login', '/admin/login', '/auth/login']

    def __init__(self, app=None, db_callback=None, telegram_token=None, telegram_chat_id=None):
        """
        Khởi tạo WAF Middleware.
        
        Args:
            app: Flask app instance
            db_callback: Hàm callback để lưu log vào database
            telegram_token: Token của Telegram Bot (lấy từ environment variable)
            telegram_chat_id: Chat ID của Telegram (lấy từ environment variable)
        """
        self.ip_requests = {}
        self.ip_404_counts = {}
        self.ip_login_fails = {}
        self.blacklisted_ips = set()
        self.tor_ips = set()
        self.malicious_hashes = set()
        self.rules = []
        self.db_callback = db_callback

        # Telegram config - lấy từ tham số hoặc environment variable
        self.telegram_token = telegram_token or os.environ.get('WAF_TELEGRAM_TOKEN', '')
        self.telegram_chat_id = telegram_chat_id or os.environ.get('WAF_TELEGRAM_CHAT_ID', '')

        if app:
            self.init_app(app)

    def init_app(self, app):
        """Tích hợp WAF vào ứng dụng Flask."""
        self._load_blacklist()
        self._load_tor_ips()
        self._load_malicious_hashes()
        self._load_rules()

        app.before_request(self._check_request)
        app.after_request(self._check_response)

        waf_logger.info(f"WAF Middleware v2.0 initialized. Loaded {len(self.rules)} rules.")

    # ================================================================
    #  PHẦN 1: TẢI DỮ LIỆU TỪ FILE
    # ================================================================

    def _load_blacklist(self):
        """Tải danh sách IP bị cấm từ blacklist.txt."""
        try:
            file_path = os.path.join(BASE_DIR, 'blacklist.txt')
            with open(file_path, 'r', encoding='utf-8') as f:
                self.blacklisted_ips = {line.strip() for line in f if line.strip()}
            waf_logger.info(f"Loaded {len(self.blacklisted_ips)} blacklisted IPs.")
        except FileNotFoundError:
            waf_logger.info("blacklist.txt not found. Starting with empty blacklist.")
        except Exception as e:
            waf_logger.error(f"Error loading blacklist: {e}")

    def _load_tor_ips(self):
        """Tải danh sách IP mạng Tor."""
        try:
            file_path = os.path.join(BASE_DIR, 'tor_ips.txt')
            with open(file_path, 'r', encoding='utf-8') as f:
                self.tor_ips = {line.strip() for line in f if line.strip()}
        except Exception:
            pass

    def _load_malicious_hashes(self):
        """Tải danh sách hash file độc hại."""
        try:
            file_path = os.path.join(BASE_DIR, 'malicious_hashes.txt')
            with open(file_path, 'r', encoding='utf-8') as f:
                self.malicious_hashes = {line.strip().lower() for line in f if line.strip()}
        except Exception:
            pass

    def _load_rules(self):
        """Tải và biên dịch các regex rules từ rules.json."""
        try:
            file_path = os.path.join(BASE_DIR, 'rules.json')
            with open(file_path, 'r', encoding='utf-8') as f:
                raw_rules = json.load(f)
                for rule in raw_rules:
                    try:
                        rule['compiled_pattern'] = re.compile(rule['pattern'], re.IGNORECASE | re.DOTALL)
                        self.rules.append(rule)
                    except re.error as e:
                        waf_logger.warning(f"Invalid regex in rule {rule.get('rule_id')}: {e}")
                waf_logger.info(f"Loaded {len(self.rules)} detection rules from rules.json")
        except Exception as e:
            waf_logger.error(f"Error loading rules: {e}")

    # ================================================================
    #  PHẦN 2: TELEGRAM ALERT
    # ================================================================

    def _send_telegram_async(self, message):
        """Gửi cảnh báo qua Telegram Bot (chạy trong thread riêng)."""
        if not self.telegram_token or not self.telegram_chat_id:
            return
        try:
            url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
            payload = {
                "chat_id": self.telegram_chat_id,
                "text": message,
                "parse_mode": "Markdown"
            }
            requests.post(url, data=payload, timeout=5)
        except Exception as e:
            waf_logger.error(f"Telegram alert error: {e}")

    # ================================================================
    #  PHẦN 3: LOGGING & ALERTING
    # ================================================================

    def _log_to_db(self, ip, attack_type, rule_id, description, payload):
        """Ghi log tấn công vào database và gửi cảnh báo Telegram."""
        # Gọi callback lưu DB nếu có
        if self.db_callback:
            try:
                self.db_callback(ip, attack_type, rule_id, description, payload)
            except Exception as e:
                waf_logger.error(f"DB callback error: {e}")

        # Ghi vào file log
        waf_logger.warning(f"ATTACK DETECTED | Type: {attack_type} | IP: {ip} | Rule: {rule_id} | Desc: {description} | Payload: {payload}")

        # Gửi Telegram alert (không gửi cho Reconnaissance để tránh spam)
        if attack_type not in ["Reconnaissance"]:
            icon_map = {
                "SQL": "💉", "XSS": "💀", "Honeypot": "🍯", "CSRF": "🎭",
                "Malicious": "🦠", "DoS": "🌊", "SSRF": "🔗", "SSTI": "🧪",
                "NoSQL": "🗄️", "RCE": "⚡", "LFI": "📂", "Brute": "🔑",
                "Command": "💻", "Tor": "🧅",
            }
            icon = "⚠️"
            for key, emoji in icon_map.items():
                if key in attack_type:
                    icon = emoji
                    break

            msg = (
                f"{icon} *WAF ALERT DETECTED*\n"
                f"➖➖➖➖➖➖➖➖➖\n"
                f"🛑 *Type:* {attack_type}\n"
                f"🌍 *IP:* `{ip}`\n"
                f"🔍 *Rule:* {description}\n"
                f"📦 *Payload:* `{str(payload)[:200]}`\n"
                f"🕒 *Time:* {time.strftime('%Y-%m-%d %H:%M:%S')}"
            )
            threading.Thread(target=self._send_telegram_async, args=(msg,), daemon=True).start()

    # ================================================================
    #  PHẦN 4: UTILITY METHODS
    # ================================================================

    def _get_client_ip(self):
        """Lấy IP thật của client (hỗ trợ reverse proxy)."""
        # Ưu tiên header X-Forwarded-For (reverse proxy) nhưng kiểm tra header giả lập để test
        fake_ip = request.headers.get('X-Fake-IP')
        if fake_ip:
            return fake_ip
        forwarded_for = request.headers.get('X-Forwarded-For')
        if forwarded_for:
            return forwarded_for.split(',')[0].strip()
        return request.remote_addr

    def _normalize_value(self, value):
        """
        Chuẩn hoá dữ liệu đầu vào để chống bypass bằng encoding.
        Bao gồm: URL decode, HTML entity decode, và lowercase.
        """
        if not isinstance(value, str):
            value = str(value)
        # URL decode nhiều lần (chống double encoding)
        decoded = value
        for _ in range(3):
            new_decoded = urllib.parse.unquote(decoded)
            if new_decoded == decoded:
                break
            decoded = new_decoded
        # HTML entity decode
        decoded = html.unescape(decoded)
        return decoded

    def _add_to_blacklist(self, ip):
        """Thêm IP vào blacklist (bộ nhớ + file)."""
        self.blacklisted_ips.add(ip)
        try:
            blacklist_path = os.path.join(BASE_DIR, 'blacklist.txt')
            with open(blacklist_path, 'a', encoding='utf-8') as f:
                f.write(f"\n{ip}")
            waf_logger.info(f"AUTO-BAN: Persisted {ip} to blacklist.txt")
        except Exception as e:
            waf_logger.error(f"Error saving blacklist: {e}")

    # ================================================================
    #  PHẦN 5: FILE UPLOAD INSPECTION
    # ================================================================

    def _inspect_uploaded_file(self, file, ip):
        """
        Kiểm tra file upload:
        - Phần mở rộng hợp lệ
        - Magic bytes khớp với extension
        - Hash không nằm trong danh sách mã độc
        - Kích thước không vượt quá giới hạn
        """
        filename = file.filename.lower()

        # Kiểm tra double extension (ví dụ: image.php.jpg)
        parts = filename.split('.')
        if len(parts) > 2:
            dangerous_exts = {'.php', '.asp', '.aspx', '.jsp', '.exe', '.bat', '.cmd', '.sh', '.py', '.pl', '.cgi'}
            for part in parts[1:-1]:
                if f'.{part}' in dangerous_exts:
                    return f"Double Extension Attack Detected: {filename}"

        # Kiểm tra extension hợp lệ
        if not any(filename.endswith(ext) for ext in self.ALLOWED_EXTENSIONS):
            return "Invalid Extension"

        # Kiểm tra kích thước file
        file.seek(0, 2)  # Seek to end
        size = file.tell()
        file.seek(0)
        if size > self.MAX_UPLOAD_SIZE:
            return f"File too large: {size} bytes (max {self.MAX_UPLOAD_SIZE})"

        # Kiểm tra magic bytes
        first_bytes = file.read(10)
        file.seek(0)
        is_valid = False
        for magic, filetype in self.MAGIC_BYTES.items():
            if first_bytes.startswith(magic):
                is_valid = True
                break
        if not is_valid:
            return "Spoofed Extension (Magic Bytes mismatch)"

        # Kiểm tra hash mã độc
        content = file.read()
        file.seek(0)
        file_hash = hashlib.sha256(content).hexdigest()  # Dùng SHA-256 thay vì MD5
        if file_hash in self.malicious_hashes:
            return f"Malicious Hash Detected: {file_hash}"

        # Kiểm tra nội dung có chứa mã thực thi không (cho file ảnh)
        if any(filename.endswith(ext) for ext in {'.jpg', '.jpeg', '.png', '.gif'}):
            content_str = content.decode('latin-1', errors='ignore')
            suspicious_patterns = ['<?php', '<%', '<script', 'eval(', 'exec(', 'system(']
            for pattern in suspicious_patterns:
                if pattern.lower() in content_str.lower():
                    return f"Embedded code detected in image: {pattern}"

        return None

    # ================================================================
    #  PHẦN 6: PAYLOAD SCANNING (NÂNG CẤP)
    # ================================================================

    def _scan_payloads(self, ip):
        """
        Quét toàn diện các payload tấn công trong:
        - Query parameters (GET)
        - Form data (POST)
        - JSON body (API)
        - Request Headers (Cookie, User-Agent, Referer)
        - URL path
        """
        payloads_to_check = []

        # 1. Query parameters & Form data
        for param, value in request.values.items():
            payloads_to_check.append((f"param:{param}", str(value)))

        # 2. JSON body (cho REST API)
        if request.is_json:
            try:
                json_data = request.get_json(silent=True)
                if json_data:
                    self._flatten_json(json_data, "json", payloads_to_check)
            except Exception:
                pass

        # 3. Request Headers quan trọng
        sensitive_headers = ['Cookie', 'User-Agent', 'Referer', 'X-Forwarded-For',
                             'X-Forwarded-Host', 'Authorization']
        for header_name in sensitive_headers:
            header_value = request.headers.get(header_name)
            if header_value:
                payloads_to_check.append((f"header:{header_name}", header_value))

        # 4. URL path (path traversal, LFI)
        payloads_to_check.append(("url_path", request.path))

        # 5. Raw query string
        if request.query_string:
            payloads_to_check.append(("query_string", request.query_string.decode('utf-8', errors='ignore')))

        # Kiểm tra từng payload qua tất cả các rules
        for source, raw_value in payloads_to_check:
            # Chuẩn hoá để chống bypass bằng encoding
            normalized_value = self._normalize_value(raw_value)

            for rule in self.rules:
                if rule['compiled_pattern'].search(normalized_value):
                    self._log_to_db(
                        ip,
                        rule['attack_type'],
                        rule['rule_id'],
                        rule['description'],
                        f"{source}={raw_value[:500]}"
                    )
                    abort(403)

    def _flatten_json(self, data, prefix, result_list):
        """Đệ quy để flatten JSON object thành danh sách key-value."""
        if isinstance(data, dict):
            for key, value in data.items():
                self._flatten_json(value, f"{prefix}.{key}", result_list)
        elif isinstance(data, list):
            for i, item in enumerate(data):
                self._flatten_json(item, f"{prefix}[{i}]", result_list)
        else:
            result_list.append((prefix, str(data)))

    # ================================================================
    #  PHẦN 7: REQUEST CHECKING (MAIN LOGIC)
    # ================================================================

    def _check_request(self):
        """Hàm kiểm tra chính - chạy TRƯỚC mỗi request."""
        # Bỏ qua các path được miễn
        if any(request.path.startswith(p) for p in self.EXEMPT_PATHS):
            return

        ip = self._get_client_ip()

        # --- CHECK 1: IP Blacklist ---
        if ip in self.blacklisted_ips:
            abort(403)

        # --- CHECK 2: Tor Network ---
        if ip in self.tor_ips:
            self._log_to_db(ip, "Tor Network", "TOR", "Tor Exit Node Blocked", "N/A")
            abort(403)

        # --- CHECK 3: Honeypot Trap ---
        if request.path in self.HONEYPOT_PATHS:
            self._log_to_db(ip, "Honeypot", "TRAP", "Honeypot Triggered", request.path)
            self._add_to_blacklist(ip)
            abort(403)

        # --- CHECK 4: GeoIP Blocking ---
        country = request.headers.get('X-Country', 'VN')
        if country in self.BLOCKED_COUNTRIES:
            self._log_to_db(ip, "GeoIP", "GEO", f"Blocked Country: {country}", country)
            abort(403)

        # --- CHECK 5: File Upload Inspection ---
        if request.method == 'POST' and request.files:
            for field_name, file in request.files.items():
                if file.filename and file.filename != '':
                    threat = self._inspect_uploaded_file(file, ip)
                    if threat:
                        self._log_to_db(ip, "Malicious Upload", "FILE", threat, file.filename)
                        abort(403)

        # --- CHECK 6: CSRF Protection ---
        if request.method in ['POST', 'PUT', 'DELETE', 'PATCH']:
            origin = request.headers.get('X-Origin-Fake') or request.headers.get('Origin')
            if origin:
                host = request.headers.get('Host')
                if host and host not in origin:
                    self._log_to_db(ip, "CSRF Attack", "CSRF_01",
                                    "Cross-Origin Request Blocked",
                                    f"Origin: {origin} -> Host: {host}")
                    abort(403)

        # --- CHECK 7: Rate Limiting ---
        now = time.time()
        if ip not in self.ip_requests or now - self.ip_requests[ip]['start'] > self.RATE_LIMIT_PERIOD:
            self.ip_requests[ip] = {'count': 1, 'start': now}
        else:
            self.ip_requests[ip]['count'] += 1

        if self.ip_requests[ip]['count'] > self.RATE_LIMIT_COUNT:
            self._log_to_db(ip, "DoS Attack", "RATE", "Rate limit exceeded",
                            f"Requests > {self.RATE_LIMIT_COUNT}/{self.RATE_LIMIT_PERIOD}s")
            abort(429)

        # --- CHECK 8: Brute Force Detection ---
        if request.method == 'POST' and any(request.path.startswith(lp) for lp in self.LOGIN_PATHS):
            if ip not in self.ip_login_fails or now - self.ip_login_fails[ip]['start'] > self.BRUTE_FORCE_PERIOD:
                self.ip_login_fails[ip] = {'count': 0, 'start': now}
            # Tracking is handled in _check_response for failed logins

        # --- CHECK 9: Request Size Limit (Anti-DoS) ---
        if request.content_length and request.content_length > self.MAX_UPLOAD_SIZE:
            self._log_to_db(ip, "DoS Attack", "SIZE", "Oversized request body",
                            f"Size: {request.content_length} bytes")
            abort(413)

        # --- CHECK 10: Payload Scanning (Regex Rules) ---
        self._scan_payloads(ip)

    # ================================================================
    #  PHẦN 8: RESPONSE CHECKING
    # ================================================================

    def _check_response(self, response):
        """Hàm kiểm tra sau mỗi request - phát hiện quét thư mục & brute-force."""
        ip = self._get_client_ip()
        now = time.time()

        # --- Phát hiện quét thư mục (Directory Scanning) ---
        if response.status_code == 404:
            if ip not in self.ip_404_counts or now - self.ip_404_counts[ip]['start'] > self.SCAN_DETECTION_PERIOD:
                self.ip_404_counts[ip] = {'count': 1, 'start': now}
            else:
                self.ip_404_counts[ip]['count'] += 1

            if self.ip_404_counts[ip]['count'] > self.SCAN_DETECTION_COUNT:
                if ip not in self.blacklisted_ips:
                    self._log_to_db(ip, "Reconnaissance", "SCAN", "Directory Scanning Detected",
                                    f"404 errors > {self.SCAN_DETECTION_COUNT}/{self.SCAN_DETECTION_PERIOD}s")
                    self._add_to_blacklist(ip)

        # --- Phát hiện Brute Force (Login thất bại) ---
        if response.status_code in [401, 403] and request.method == 'POST':
            if any(request.path.startswith(lp) for lp in self.LOGIN_PATHS):
                if ip not in self.ip_login_fails or now - self.ip_login_fails[ip]['start'] > self.BRUTE_FORCE_PERIOD:
                    self.ip_login_fails[ip] = {'count': 1, 'start': now}
                else:
                    self.ip_login_fails[ip]['count'] += 1

                if self.ip_login_fails[ip]['count'] > self.BRUTE_FORCE_COUNT:
                    if ip not in self.blacklisted_ips:
                        self._log_to_db(ip, "Brute Force", "BRUTE", "Brute Force Attack Detected",
                                        f"Failed logins > {self.BRUTE_FORCE_COUNT}/{self.BRUTE_FORCE_PERIOD}s")
                        self._add_to_blacklist(ip)

        # --- Security Headers (Bảo vệ phía client) ---
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        response.headers['Permissions-Policy'] = 'geolocation=(), microphone=(), camera=()'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data:;"

        return response