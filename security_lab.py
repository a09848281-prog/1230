from __future__ import annotations

import hashlib
import ipaddress
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed


COMMON_PORTS = (21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443)
DEMO_WORDS = ("password", "password123", "letmein", "qwerty123", "lab-demo",
              "welcome123", "admin123", "correct-horse", "sample-secret")


def require_private_ip(target: str) -> str:
    try:
        address = ipaddress.ip_address(target.strip())
    except ValueError as exc:
        raise ValueError("対象にはIPアドレスを指定してください。") from exc
    if not (address.is_private or address.is_loopback):
        raise ValueError("検証対象はプライベートIPまたはlocalhostに限定しています。")
    return str(address)


def scan_private_tcp_ports(target: str, ports=COMMON_PORTS, timeout: float = 0.35) -> list[dict]:
    """Low-rate TCP connect scan of a single private/loopback host."""
    host = require_private_ip(target)
    selected = sorted({int(p) for p in ports})
    if not selected or len(selected) > 32 or any(p < 1 or p > 65535 for p in selected):
        raise ValueError("ポートは1〜65535から最大32個まで指定してください。")
    if timeout < 0.1 or timeout > 2:
        raise ValueError("タイムアウトは0.1〜2秒にしてください。")

    def probe(port):
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return {"port": port, "state": "open"}
        except ConnectionRefusedError:
            return {"port": port, "state": "closed"}
        except (TimeoutError, OSError):
            return {"port": port, "state": "filtered_or_unreachable"}

    results = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(probe, port) for port in selected]
        for future in as_completed(futures):
            results.append(future.result())
    return sorted(results, key=lambda row: row["port"])


def password_strength(password: str) -> dict:
    """In-memory strength feedback. The caller must not persist the input."""
    if not password:
        return {"score": 0, "label": "未入力", "issues": ["パスワードを入力してください。"]}
    issues = []
    if len(password) < 12:
        issues.append("12文字以上を推奨します。")
    if len(set(password)) <= 3:
        issues.append("使用文字の種類が少なすぎます。")
    if password.lower() in {"password", "password123", "qwerty", "123456789", "admin"}:
        issues.append("非常によく使われる危険な文字列です。")
    classes = sum(bool(check) for check in (
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ))
    score = min(4, (1 if len(password) >= 8 else 0)
                + (1 if len(password) >= 12 else 0)
                + (1 if len(password) >= 16 else 0)
                + (1 if classes >= 3 else 0))
    labels = ("非常に弱い", "弱い", "普通", "強い", "とても強い")
    return {"score": score, "label": labels[score], "issues": issues or ["基本的な長さ・文字種の条件を満たしています。"]}


def toy_dictionary_demo(secret: str) -> dict:
    """Tiny educational demo that hashes an in-memory sample; accepts no hash files."""
    if not secret or len(secret) > 80:
        raise ValueError("デモ用文字列は1〜80文字にしてください。")
    target = hashlib.sha256(("LAB-DEMO:" + secret).encode("utf-8")).hexdigest()
    attempts = 0
    found = None
    for candidate in DEMO_WORDS:
        attempts += 1
        digest = hashlib.sha256(("LAB-DEMO:" + candidate).encode("utf-8")).hexdigest()
        if digest == target:
            found = candidate
            break
    return {
        "hash_prefix": target[:16],
        "attempts": attempts,
        "matched": found is not None,
        "demo_match": found,
        "note": "アプリ内の固定デモ候補だけを照合しました。外部ハッシュ・アカウント・ログイン先は対象外です。",
    }


def audit_private_web_url(url: str, timeout: float = 4.0) -> dict:
    """Fetch only a private/loopback HTTP(S) endpoint; TLS validation stays enabled."""
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("http:// または https:// のURLを入力してください。")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80),
                                       type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"ホスト名を解決できません: {exc}") from exc
    resolved = {item[4][0] for item in addresses}
    if not resolved:
        raise ValueError("ホストのIPアドレスを取得できません。")
    for address_text in resolved:
        address = ipaddress.ip_address(address_text.split("%", 1)[0])
        if not (address.is_private or address.is_loopback):
            raise ValueError("外部公開サイトへのスキャンは無効です。プライベート検証サイトを指定してください。")
    request = urllib.request.Request(url, headers={"User-Agent": "LabWiFiManager-LocalAudit/1.0"})
    context = ssl.create_default_context()

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(
        NoRedirect,
        urllib.request.HTTPSHandler(context=context),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            headers = {k.lower(): v for k, v in response.headers.items()}
            return {
                "status": response.status,
                "final_url": response.geturl(),
                "headers": headers,
                "security_headers": {
                    key: headers.get(key, "未設定")
                    for key in ("content-security-policy", "strict-transport-security",
                                "x-content-type-options", "x-frame-options",
                                "referrer-policy", "permissions-policy")
                },
                "body_bytes_read": len(response.read(4096)),
            }
    except urllib.error.HTTPError as exc:
        return {
            "status": exc.code,
            "final_url": exc.geturl(),
            "headers": {k.lower(): v for k, v in exc.headers.items()},
            "security_headers": {},
            "body_bytes_read": 0,
        }
