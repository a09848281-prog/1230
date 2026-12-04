from __future__ import annotations

from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlparse
import html
import smtplib
import uuid


class AwarenessPortal:
    """Loopback-only awareness demo portal. It never asks for or records passwords."""

    def __init__(self, event_callback=None):
        self._server = None
        self._thread = None
        self._token = uuid.uuid4().hex
        self._event_callback = event_callback or (lambda category, detail: None)

    @property
    def url(self) -> str | None:
        if not self._server:
            return None
        return f"http://127.0.0.1:{self._server.server_port}/{self._token}"

    def start(self) -> str:
        if self._server:
            return self.url or ""
        callback = self._event_callback
        token = self._token

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urlparse(self.path)
                if parsed.path.strip("/") not in {token, f"{token}/complete"}:
                    self.send_error(404)
                    return
                if parsed.path.endswith("/complete"):
                    callback("awareness", "User completed local awareness exercise")
                    body = """<!doctype html><meta charset="utf-8"><title>Training complete</title>
                    <main><h1>訓練完了</h1><p>これはローカルのセキュリティ意識訓練でした。</p>
                    <p>実際のパスワードや個人情報は入力・送信されていません。</p></main>"""
                else:
                    callback("awareness", "Training landing page opened")
                    safe_path = html.escape(self.path)
                    body = f"""<!doctype html><html lang="ja"><meta charset="utf-8">
                    <meta name="viewport" content="width=device-width,initial-scale=1">
                    <title>セキュリティ意識訓練</title>
                    <style>body{{font-family:Segoe UI,sans-serif;background:#101827;color:#eef;padding:32px}}
                    main{{max-width:680px;margin:8vh auto;background:#1d2b40;padding:32px;border-radius:16px}}
                    a{{display:inline-block;background:#55a9e8;color:#071321;padding:12px 20px;border-radius:8px;text-decoration:none}}
                    .tag{{color:#8fd3ff}} </style><main><p class="tag">LAB WIFI MANAGER • AWARENESS EXERCISE</p>
                    <h1>アカウント通知を確認してください</h1>
                    <p>このページは人的要因に関する<strong>訓練用デモ</strong>です。</p>
                    <p>送信元・リンク先・緊急性をあおる表現を確認する練習をします。</p>
                    <p><a href="/{token}/complete">訓練結果を確認する</a></p>
                    <small>実際の認証情報を入力するフォームはありません。</small></main></html>"""
                payload = body.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, fmt, *args):
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        callback("awareness", "Loopback-only awareness portal started")
        return self.url or ""

    def stop(self):
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
            self._thread = None
            self._event_callback("awareness", "Loopback awareness portal stopped")


def build_training_email(recipient: str, landing_url: str) -> EmailMessage:
    if "@" not in recipient or any(ch in recipient for ch in "\r\n"):
        raise ValueError("宛先メールアドレスを確認してください。")
    if not landing_url.startswith("http://127.0.0.1:"):
        raise ValueError("訓練ページURLは127.0.0.1のローカルURLに限ります。")
    message = EmailMessage()
    message["To"] = recipient
    message["From"] = "Lab WiFi Manager Pro <awareness@localhost>"
    message["Subject"] = "[訓練用] セキュリティ意識確認"
    message["X-Lab-Training"] = "authorized-awareness-exercise"
    message.set_content(
        "これはローカル検証用のセキュリティ意識訓練メールです。\n"
        "実際のサービスを装ったり、パスワード等の秘密情報を求めたりしません。\n\n"
        f"訓練ページ: {landing_url}\n"
    )
    return message


def send_to_local_mail_sink(message: EmailMessage, host: str = "127.0.0.1", port: int = 1025):
    """Send only to a local SMTP sink such as a developer mail catcher."""
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("安全のためSMTP送信先はこのPC内（localhost）のみ許可しています。")
    if not 1 <= int(port) <= 65535:
        raise ValueError("SMTPポートが不正です。")
    with smtplib.SMTP(host, int(port), timeout=5) as smtp:
        smtp.send_message(message)
