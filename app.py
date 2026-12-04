import ctypes
import os
import re
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import psutil
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QApplication, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog,
    QFormLayout, QFrame, QHBoxLayout, QLabel, QLineEdit, QMainWindow,
    QMessageBox, QPushButton, QPlainTextEdit, QStackedWidget, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget, QHeaderView, QTextBrowser
)

from core import format_bytes, parse_arp_neighbors
from awareness import AwarenessPortal, build_training_email, send_to_local_mail_sink
from security_lab import (audit_private_web_url, password_strength, scan_private_tcp_ports, toy_dictionary_demo)


APP_NAME = "Lab WiFi Manager Pro"
DATA_DIR = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "LabWiFiManager"
CAPTURE_DIR = DATA_DIR / "captures"
DB_PATH = DATA_DIR / "data" / "manager.db"


def is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def run_command(args: list[str], timeout: int = 25) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, capture_output=True, timeout=timeout, check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
    )


def open_database() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_PATH)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            category TEXT NOT NULL,
            detail TEXT NOT NULL
        )
    """)
    connection.execute("""
        CREATE TABLE IF NOT EXISTS device_policies (
            ip TEXT PRIMARY KEY,
            download_mbps REAL NOT NULL DEFAULT 0,
            upload_mbps REAL NOT NULL DEFAULT 0,
            quota_mb REAL NOT NULL DEFAULT 0,
            ban_requested INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    """)
    connection.commit()
    return connection


def log_event(category: str, detail: str) -> None:
    try:
        with open_database() as db:
            db.execute(
                "INSERT INTO events(category, detail) VALUES (?, ?)",
                (category, detail[:1000])
            )
    except sqlite3.Error:
        pass


def local_adapters() -> list[dict]:
    rows = []
    counters = psutil.net_io_counters(pernic=True)
    for name, addresses in psutil.net_if_addrs().items():
        ipv4 = [a for a in addresses if a.family == socket.AF_INET]
        if not ipv4:
            continue
        stats = psutil.net_if_stats().get(name)
        counter = counters.get(name)
        rows.append({
            "name": name,
            "ip": ipv4[0].address,
            "netmask": ipv4[0].netmask or "",
            "up": bool(stats and stats.isup),
            "speed": stats.speed if stats else 0,
            "sent": counter.bytes_sent if counter else 0,
            "recv": counter.bytes_recv if counter else 0,
        })
    return rows


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
        self.db = open_database()
        self.last_counters = psutil.net_io_counters()
        self.last_tick = time.monotonic()
        self.capture_etl = None
        self.capture_active = False
        self.awareness_portal = None
        self.setWindowTitle(APP_NAME)
        self.resize(1240, 790)
        self.setMinimumSize(1000, 650)
        self.setStyleSheet(self.stylesheet())
        self.build_ui()
        self.refresh_devices()
        self.refresh_policies()
        self.refresh_dashboard()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_dashboard)
        self.timer.start(1000)

    @staticmethod
    def stylesheet() -> str:
        return """
        QWidget { background: #10141d; color: #e7edf7; font-family: Segoe UI; font-size: 10pt; }
        QFrame#Sidebar { background: #171e2a; border-right: 1px solid #293448; }
        QPushButton { background: #202b3b; color: #e7edf7; border: 1px solid #33445d;
                      border-radius: 7px; padding: 9px 12px; text-align: left; }
        QPushButton:hover { background: #2c3d55; }
        QPushButton:pressed { background: #34577d; }
        QLabel#Title { font-size: 17pt; font-weight: 700; color: #76c7ff; }
        QLabel#Section { font-size: 15pt; font-weight: 700; }
        QLabel#Muted { color: #9eacc0; }
        QLineEdit, QPlainTextEdit, QComboBox, QDoubleSpinBox {
            background: #151d29; border: 1px solid #34435a; border-radius: 6px; padding: 7px;
        }
        QTableWidget { background: #151d29; alternate-background-color: #1a2432;
                       gridline-color: #2a374b; border: 1px solid #34435a; }
        QHeaderView::section { background: #202b3b; padding: 7px; border: 0; }
        QCheckBox { spacing: 8px; }
        """

    def build_ui(self):
        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(225)
        side_layout = QVBoxLayout(sidebar)
        title = QLabel("LAB WIFI\nMANAGER PRO")
        title.setObjectName("Title")
        side_layout.addWidget(title)
        side_layout.addSpacing(15)
        self.stack = QStackedWidget()
        self.pages = {}
        entries = [
            ("Dashboard", self.page_dashboard),
            ("Wi-Fi / Adapters", self.page_wifi),
            ("Connected Devices", self.page_devices),
            ("Traffic Analyzer", self.page_traffic),
            ("Packet Analysis", self.page_packets),
            ("Research Lab", self.page_research_lab),
            ("Access Control", self.page_policies),
            ("Web Redirect", self.page_redirect),
            ("Settings", self.page_settings),
        ]
        for name, builder in entries:
            page = builder()
            self.pages[name] = page
            self.stack.addWidget(page)
            button = QPushButton(name)
            button.clicked.connect(lambda checked=False, key=name: self.show_page(key))
            side_layout.addWidget(button)
        side_layout.addStretch(1)
        side_layout.addWidget(QLabel("Windows 11 • Local only"))
        root_layout.addWidget(sidebar)
        root_layout.addWidget(self.stack, 1)
        self.setCentralWidget(root)

    def show_page(self, name: str):
        self.stack.setCurrentWidget(self.pages[name])
        if name == "Connected Devices":
            self.refresh_devices()
        elif name == "Access Control":
            self.refresh_policies()
        elif name == "Wi-Fi / Adapters":
            self.refresh_wifi_page()

    def make_page(self, title: str, subtitle: str = ""):
        page = QWidget()
        layout = QVBoxLayout(page)
        heading = QLabel(title)
        heading.setObjectName("Section")
        layout.addWidget(heading)
        if subtitle:
            note = QLabel(subtitle)
            note.setObjectName("Muted")
            note.setWordWrap(True)
            layout.addWidget(note)
        return page, layout

    def page_dashboard(self):
        page, layout = self.make_page(
            "Dashboard",
            "Windowsホストの状態と、現在このPCから観測できる情報を表示します。"
        )
        self.dashboard_text = QPlainTextEdit()
        self.dashboard_text.setReadOnly(True)
        layout.addWidget(self.dashboard_text)
        return page

    def page_wifi(self):
        page, layout = self.make_page(
            "Wi-Fi / Adapter Manager",
            "ネットワークアダプターを検出します。Windows Mobile Hotspotの制御・接続クライアントの完全な列挙は、Windows APIと端末構成に依存します。"
        )
        self.wifi_text = QPlainTextEdit()
        self.wifi_text.setReadOnly(True)
        layout.addWidget(self.wifi_text)
        button = QPushButton("アダプター情報を更新")
        button.clicked.connect(self.refresh_wifi_page)
        layout.addWidget(button)
        return page

    def page_devices(self):
        page, layout = self.make_page(
            "Connected Devices",
            "Windows ARP近隣キャッシュの表示です。スリープ中・通信していない端末やクライアント分離された端末は表示されない場合があります。"
        )
        bar = QHBoxLayout()
        refresh = QPushButton("ARPキャッシュを更新")
        refresh.clicked.connect(self.refresh_devices)
        bar.addWidget(refresh)
        bar.addStretch(1)
        layout.addLayout(bar)
        self.device_table = QTableWidget(0, 3)
        self.device_table.setHorizontalHeaderLabels(["IP Address", "MAC Address", "Hostname (best effort)"])
        self.device_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.device_table)
        return page

    def page_traffic(self):
        page, layout = self.make_page(
            "Traffic Analyzer",
            "ホストPC全体の送受信カウンターです。これはWi-Fiクライアントごとの通信量ではありません。"
        )
        self.traffic_text = QPlainTextEdit()
        self.traffic_text.setReadOnly(True)
        layout.addWidget(self.traffic_text)
        return page

    def page_packets(self):
        page, layout = self.make_page(
            "Packet Analysis",
            "PktMonで取得した通信を一時解析します。DNSと平文HTTPのメタデータを表示し、本文・フォーム入力値・キー入力は記録しません。HTTPSの完全なURLパスや本文は通常取得できません。"
        )
        bar = QHBoxLayout()
        self.capture_start_button = QPushButton("PktMon キャプチャ開始")
        self.capture_start_button.clicked.connect(self.start_capture)
        self.capture_stop_button = QPushButton("停止して解析")
        self.capture_stop_button.clicked.connect(self.stop_capture)
        self.capture_stop_button.setEnabled(False)
        import_button = QPushButton("PCAP/PCAPNGを解析")
        import_button.clicked.connect(self.import_pcap)
        bar.addWidget(self.capture_start_button)
        bar.addWidget(self.capture_stop_button)
        bar.addWidget(import_button)
        layout.addLayout(bar)
        self.packet_text = QPlainTextEdit()
        self.packet_text.setReadOnly(True)
        layout.addWidget(self.packet_text)
        return page

    def page_policies(self):
        page, layout = self.make_page(
            "Access Control & Per-device Policies",
            "端末ごとの制限値をローカル保存します。Windows Mobile Hotspotに対する帯域制限・通信量超過時の遮断・BANは、対応AP制御バックエンドがない限り強制適用されません。"
        )
        form = QFormLayout()
        self.policy_ip = QLineEdit()
        self.policy_ip.setPlaceholderText("例: 192.168.137.25")
        self.down_limit = QDoubleSpinBox()
        self.down_limit.setRange(0, 100000)
        self.down_limit.setSuffix(" Mbps (0 = 無制限)")
        self.up_limit = QDoubleSpinBox()
        self.up_limit.setRange(0, 100000)
        self.up_limit.setSuffix(" Mbps (0 = 無制限)")
        self.quota_limit = QDoubleSpinBox()
        self.quota_limit.setRange(0, 100000000)
        self.quota_limit.setSuffix(" MB (0 = 無制限)")
        self.ban_check = QCheckBox("BAN希望（制御バックエンド接続後に適用）")
        form.addRow("対象IP", self.policy_ip)
        form.addRow("下り速度上限", self.down_limit)
        form.addRow("上り速度上限", self.up_limit)
        form.addRow("通信量上限", self.quota_limit)
        form.addRow("", self.ban_check)
        layout.addLayout(form)
        save = QPushButton("端末ポリシーを保存")
        save.clicked.connect(self.save_policy)
        layout.addWidget(save)
        self.policy_table = QTableWidget(0, 6)
        self.policy_table.setHorizontalHeaderLabels(["IP", "Down Mbps", "Up Mbps", "Quota MB", "BAN", "適用状態"])
        self.policy_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        layout.addWidget(self.policy_table, 1)
        warning = QLabel("注意：この画面の速度・通信量・BAN設定はポリシーとして保存されます。現在の汎用Windowsホットスポット環境では強制適用を保証しません。")
        warning.setObjectName("Muted")
        warning.setWordWrap(True)
        layout.addWidget(warning)
        return page

    def page_research_lab(self):
        page, layout = self.make_page(
            "Security Research Lab",
            "許可されたプライベート検証環境向けの低負荷スキャン、Web設定監査、パスワード強度確認、人的要因訓練です。外部サイト・他人の認証情報は対象にしません。"
        )

        scan_title = QLabel("Private Network Port Check")
        scan_title.setObjectName("Section")
        layout.addWidget(scan_title)
        scan_row = QHBoxLayout()
        self.scan_target = QLineEdit("127.0.0.1")
        self.scan_target.setPlaceholderText("プライベートIP / 127.0.0.1")
        scan_button = QPushButton("最大24ポートを検査")
        scan_button.clicked.connect(self.run_private_scan)
        scan_row.addWidget(self.scan_target)
        scan_row.addWidget(scan_button)
        layout.addLayout(scan_row)
        self.scan_output = QPlainTextEdit()
        self.scan_output.setReadOnly(True)
        self.scan_output.setMaximumHeight(120)
        layout.addWidget(self.scan_output)

        web_title = QLabel("Private Web Security Header Audit")
        web_title.setObjectName("Section")
        layout.addWidget(web_title)
        web_row = QHBoxLayout()
        self.web_audit_url = QLineEdit("http://127.0.0.1:8000/")
        web_button = QPushButton("HTTPヘッダーを検査")
        web_button.clicked.connect(self.run_web_audit)
        web_row.addWidget(self.web_audit_url)
        web_row.addWidget(web_button)
        layout.addLayout(web_row)
        self.web_audit_output = QPlainTextEdit()
        self.web_audit_output.setReadOnly(True)
        self.web_audit_output.setMaximumHeight(150)
        layout.addWidget(self.web_audit_output)

        password_title = QLabel("Password Strength / Dictionary Demonstration")
        password_title.setObjectName("Section")
        layout.addWidget(password_title)
        password_row = QHBoxLayout()
        self.password_entry = QLineEdit()
        self.password_entry.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_entry.setPlaceholderText("テスト用文字列（入力は保存されません）")
        password_button = QPushButton("強度を確認")
        password_button.clicked.connect(self.run_password_audit)
        password_row.addWidget(self.password_entry)
        password_row.addWidget(password_button)
        layout.addLayout(password_row)
        self.password_output = QPlainTextEdit()
        self.password_output.setReadOnly(True)
        self.password_output.setMaximumHeight(100)
        layout.addWidget(self.password_output)

        awareness_title = QLabel("Human-factor Awareness Simulation")
        awareness_title.setObjectName("Section")
        layout.addWidget(awareness_title)
        awareness_note = QLabel(
            "ローカルホスト限定の訓練ページを生成します。パスワード欄・認証情報収集はありません。"
            "メールは.eml書き出し、またはlocalhost:1025のメール受信テストサーバーにのみ送信できます。"
        )
        awareness_note.setObjectName("Muted")
        awareness_note.setWordWrap(True)
        layout.addWidget(awareness_note)
        email_row = QHBoxLayout()
        self.awareness_recipient = QLineEdit("trainee@example.test")
        self.awareness_recipient.setPlaceholderText("訓練用宛先")
        start_portal = QPushButton("ローカル訓練サイト開始")
        start_portal.clicked.connect(self.start_awareness_portal)
        stop_portal = QPushButton("停止")
        stop_portal.clicked.connect(self.stop_awareness_portal)
        email_row.addWidget(self.awareness_recipient)
        email_row.addWidget(start_portal)
        email_row.addWidget(stop_portal)
        layout.addLayout(email_row)
        self.awareness_url_label = QLabel("訓練サイト: 停止中")
        self.awareness_url_label.setObjectName("Muted")
        layout.addWidget(self.awareness_url_label)
        email_buttons = QHBoxLayout()
        export_email = QPushButton(".emlを保存")
        export_email.clicked.connect(self.export_awareness_email)
        send_email = QPushButton("localhostメール受信箱へテスト送信")
        send_email.clicked.connect(self.send_awareness_email)
        email_buttons.addWidget(export_email)
        email_buttons.addWidget(send_email)
        layout.addLayout(email_buttons)
        self.awareness_preview = QTextBrowser()
        self.awareness_preview.setMaximumHeight(125)
        self.awareness_preview.setHtml(
            "<h3>セキュリティ意識訓練ページのプレビュー</h3>"
            "<p>リンク先・送信元・緊急性をあおる表現を確認する練習用です。</p>"
            "<p><b>実際のパスワードや秘密情報は入力・送信しません。</b></p>"
        )
        layout.addWidget(self.awareness_preview)
        layout.addStretch(1)
        return page

    def run_private_scan(self):
        try:
            rows = scan_private_tcp_ports(self.scan_target.text())
            lines = [f"対象: {self.scan_target.text().strip()}", f"結果: {len(rows)} ポート", ""]
            lines.extend(f"{row['port']}/tcp  {row['state']}" for row in rows)
            self.scan_output.setPlainText("\n".join(lines))
            log_event("private_scan", f"Scanned private target {self.scan_target.text().strip()} ({len(rows)} ports)")
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, str(exc))

    def run_web_audit(self):
        try:
            result = audit_private_web_url(self.web_audit_url.text())
            lines = [f"HTTP status: {result.get('status')}",
                     f"Final URL: {result.get('final_url')}", "Security headers:"]
            for name, value in result.get("security_headers", {}).items():
                lines.append(f"  {name}: {value}")
            lines.append(f"Response bytes sampled: {result.get('body_bytes_read', 0)}")
            self.web_audit_output.setPlainText("\n".join(lines))
            log_event("web_audit", f"Audited private endpoint {self.web_audit_url.text().strip()}")
        except Exception as exc:
            self.web_audit_output.setPlainText(f"検査できませんでした: {exc}")

    def run_password_audit(self):
        secret = self.password_entry.text()
        if not secret:
            QMessageBox.information(self, APP_NAME, "テスト用文字列を入力してください。")
            return
        try:
            result = password_strength(secret)
            demo = toy_dictionary_demo(secret)
            lines = [
                f"強度評価: {result['label']} ({result['score']}/4)",
                *[f"・{item}" for item in result["issues"]],
                "",
                "固定デモ辞書との照合:",
                f"試行数: {demo['attempts']}",
                f"一致: {'あり（訓練用候補）' if demo['matched'] else 'なし'}",
                demo["note"],
                "",
                "入力文字列は保存・ログ記録していません。実ハッシュファイルやログイン先への総当たりは行いません。"
            ]
            self.password_output.setPlainText("\n".join(lines))
            self.password_entry.clear()
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, str(exc))

    def start_awareness_portal(self):
        try:
            if self.awareness_portal:
                self.awareness_portal.stop()
            self.awareness_portal = AwarenessPortal(log_event)
            url = self.awareness_portal.start()
            self.awareness_url_label.setText("訓練サイト: " + url)
            self.awareness_preview.setHtml(
                "<h3>アカウント通知を確認してください</h3>"
                "<p>これは人的要因に関する訓練用デモです。</p>"
                "<p>送信元・リンク先・緊急性をあおる表現を見分ける練習です。</p>"
                "<p><b>認証情報の入力欄はありません。</b></p>"
            )
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, f"訓練サイトを開始できません: {exc}")

    def stop_awareness_portal(self):
        if self.awareness_portal:
            self.awareness_portal.stop()
            self.awareness_portal = None
        self.awareness_url_label.setText("訓練サイト: 停止中")

    def _build_awareness_email(self):
        if not self.awareness_portal or not self.awareness_portal.url:
            raise RuntimeError("先にローカル訓練サイトを開始してください。")
        return build_training_email(self.awareness_recipient.text().strip(), self.awareness_portal.url)

    def export_awareness_email(self):
        try:
            message = self._build_awareness_email()
            path, _ = QFileDialog.getSaveFileName(
                self, "訓練メールを保存", str(Path.home() / "awareness-training.eml"),
                "Email message (*.eml)"
            )
            if path:
                Path(path).write_bytes(message.as_bytes())
                QMessageBox.information(self, APP_NAME, "訓練メールを.eml形式で保存しました。")
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, str(exc))

    def send_awareness_email(self):
        try:
            message = self._build_awareness_email()
            send_to_local_mail_sink(message, "127.0.0.1", 1025)
            QMessageBox.information(
                self, APP_NAME,
                "localhost:1025のテスト用SMTPサーバーへ送信しました。外部メールサーバーには送信していません。"
            )
        except Exception as exc:
            QMessageBox.warning(
                self, APP_NAME,
                f"ローカルメール受信箱への送信に失敗しました。MailHog等のlocalhost:1025受信サーバーを起動してください。\n{exc}"
            )

    def page_redirect(self):
        page, layout = self.make_page(
            "Web Redirect / Captive Portal",
            "ネットワーク全体への誘導は、管理下のAPでDHCP/DNS/HTTPの構成を制御できる場合に限って実装します。"
        )
        info = QPlainTextEdit()
        info.setReadOnly(True)
        info.setPlainText(
            "予定機能\n"
            "• 管理下のHTTPテストサイトから指定ページへの301/302転送\n"
            "• 検証用Wi-FiのCaptive Portalと利用規約ページ\n"
            "• 端末別ルール・アクセスイベント\n\n"
            "第三者サイトのHTTPS通信を偽装・改ざんしたり、証明書検証を回避したりはしません。"
            "Googleなど第三者のHTTPSサイトを強制的に別ページへ差し替える機能はありません。\n\n"
            "この初期プレビューでは、ネットワーク転送ルールはまだ有効化していません。"
        )
        layout.addWidget(info)
        return page

    def page_settings(self):
        page, layout = self.make_page("Settings", "データはこのPCのユーザープロファイル内に保存します。")
        self.settings_text = QPlainTextEdit()
        self.settings_text.setReadOnly(True)
        self.settings_text.setPlainText(
            f"データフォルダー: {DATA_DIR}\n"
            f"SQLite: {DB_PATH}\n"
            f"キャプチャ一時フォルダー: {CAPTURE_DIR}\n"
            f"管理者権限: {'あり' if is_windows_admin() else 'なし'}\n"
            "Python: EXEビルド時に同梱（利用者によるインストール不要）"
        )
        layout.addWidget(self.settings_text)
        return page

    def refresh_dashboard(self):
        adapters = local_adapters()
        now = time.monotonic()
        counters = psutil.net_io_counters()
        elapsed = max(now - self.last_tick, 0.001)
        up_rate = max(0, counters.bytes_sent - self.last_counters.bytes_sent) / elapsed
        down_rate = max(0, counters.bytes_recv - self.last_counters.bytes_recv) / elapsed
        self.last_counters = counters
        self.last_tick = now
        lines = [
            f"OS: {sys.getwindowsversion().build if os.name == 'nt' else sys.platform}",
            f"管理者権限: {'あり' if is_windows_admin() else 'なし（PktMon開始時に必要）'}",
            f"ネットワークアダプター: {len(adapters)} 件",
            f"ホスト送信合計: {format_bytes(counters.bytes_sent)}",
            f"ホスト受信合計: {format_bytes(counters.bytes_recv)}",
            f"ホスト上り速度: {format_bytes(up_rate)}/s",
            f"ホスト下り速度: {format_bytes(down_rate)}/s",
            "",
            "アダプター一覧:"
        ]
        for a in adapters:
            lines.append(
                f"  {a['name']} | IPv4 {a['ip']} | {'Up' if a['up'] else 'Down'} | "
                f"送信 {format_bytes(a['sent'])} | 受信 {format_bytes(a['recv'])}"
            )
        self.dashboard_text.setPlainText("\n".join(lines))
        if hasattr(self, "traffic_text"):
            self.traffic_text.setPlainText(
                f"ホスト全体 上り: {format_bytes(up_rate)}/s\n"
                f"ホスト全体 下り: {format_bytes(down_rate)}/s\n\n"
                f"累計送信: {format_bytes(counters.bytes_sent)}\n"
                f"累計受信: {format_bytes(counters.bytes_recv)}\n\n"
                "注：このカウンターから個別Wi-Fi端末の通信量を分離できるとは限りません。"
            )

    def refresh_wifi_page(self):
        adapters = local_adapters()
        lines = ["検出されたIPv4アダプター:"]
        for a in adapters:
            lines.append(
                f"{a['name']}\n  IPv4: {a['ip']}\n  Netmask: {a['netmask']}\n"
                f"  状態: {'Up' if a['up'] else 'Down'}\n  Link speed: {a['speed']} Mbps\n"
            )
        commands = [
            ("WLAN interfaces", ["netsh", "wlan", "show", "interfaces"]),
            ("WLAN driver capabilities", ["netsh", "wlan", "show", "drivers"]),
            ("Nearby access points (SSID/BSSID/signal/security)", ["netsh", "wlan", "show", "networks", "mode=bssid"]),
        ]
        for label, command in commands:
            try:
                result = run_command(command, timeout=12)
                output = (result.stdout or b"").decode(errors="replace")
                error = (result.stderr or b"").decode(errors="replace")
                lines.extend(["", f"{label}:", output[:9000] or error[:2000] or "(no output)"])
                if result.returncode != 0:
                    lines.append(f"終了コード: {result.returncode}")
            except Exception as exc:
                lines.append(f"\\n{label} 取得エラー: {exc}")
        lines.extend([
            "",
            "Mobile Hotspotの制御状態: このプレビューではWinRT Tethering API未接続のため未判定。",
            "この表示は、Wi-Fiがアクセスポイントとして稼働していることを意味しません。"
        ])
        self.wifi_text.setPlainText("\n".join(lines))

    def refresh_devices(self):
        try:
            result = run_command(["arp", "-a"], timeout=10)
            text = (result.stdout or b"").decode(errors="replace")
            devices = parse_arp_neighbors(text)
            self.device_table.setRowCount(0)
            for device in devices:
                row = self.device_table.rowCount()
                self.device_table.insertRow(row)
                hostname = ""
                try:
                    hostname = socket.gethostbyaddr(device["ip"])[0]
                except (OSError, socket.herror):
                    pass
                for col, value in enumerate((device["ip"], device["mac"], hostname)):
                    self.device_table.setItem(row, col, QTableWidgetItem(value))
            log_event("discovery", f"ARP cache entries: {len(devices)}")
        except Exception as exc:
            QMessageBox.warning(self, APP_NAME, f"ARPキャッシュの取得に失敗しました。\n{exc}")

    def save_policy(self):
        ip = self.policy_ip.text().strip()
        parts = ip.split(".")
        if len(parts) != 4:
            QMessageBox.warning(self, APP_NAME, "IPv4アドレスを入力してください。")
            return
        try:
            import ipaddress
            ipaddress.IPv4Address(ip)
        except ValueError:
            QMessageBox.warning(self, APP_NAME, "正しいIPv4アドレスではありません。")
            return
        if not (ipaddress.IPv4Address(ip).is_private or ipaddress.IPv4Address(ip).is_loopback):
            QMessageBox.warning(self, APP_NAME, "端末ポリシーはプライベートIPまたはlocalhostだけ登録できます。")
            return
        values = (
            ip, self.down_limit.value(), self.up_limit.value(),
            self.quota_limit.value(), int(self.ban_check.isChecked())
        )
        with self.db:
            self.db.execute("""
                INSERT INTO device_policies(ip, download_mbps, upload_mbps, quota_mb, ban_requested, updated_at)
                VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(ip) DO UPDATE SET
                  download_mbps=excluded.download_mbps,
                  upload_mbps=excluded.upload_mbps,
                  quota_mb=excluded.quota_mb,
                  ban_requested=excluded.ban_requested,
                  updated_at=CURRENT_TIMESTAMP
            """, values)
        log_event("policy", f"Saved policy for {ip}; values are not enforced by this build")
        self.refresh_policies()
        QMessageBox.information(
            self, APP_NAME,
            "端末ポリシーを保存しました。\n現バージョンでは、AP側の強制制御はまだ適用されません。"
        )

    def refresh_policies(self):
        if not hasattr(self, "policy_table"):
            return
        rows = self.db.execute(
            "SELECT ip, download_mbps, upload_mbps, quota_mb, ban_requested FROM device_policies ORDER BY ip"
        ).fetchall()
        self.policy_table.setRowCount(0)
        for record in rows:
            row = self.policy_table.rowCount()
            self.policy_table.insertRow(row)
            display = [
                record[0], str(record[1]), str(record[2]), str(record[3]),
                "希望" if record[4] else "OFF", "未適用（AP連携待ち）"
            ]
            for col, value in enumerate(display):
                self.policy_table.setItem(row, col, QTableWidgetItem(value))

    def start_capture(self):
        if os.name != "nt":
            QMessageBox.warning(self, APP_NAME, "PktMonはWindows専用です。")
            return
        if not is_windows_admin():
            QMessageBox.warning(
                self, APP_NAME,
                "パケットキャプチャには管理者権限が必要です。アプリを右クリックして「管理者として実行」してください。"
            )
            return
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.capture_etl = CAPTURE_DIR / f"capture-{stamp}.etl"
        try:
            result = run_command([
                "pktmon", "start", "--capture", "--comp", "nics",
                "--pkt-size", "128", "--file-name", str(self.capture_etl)
            ], timeout=20)
            output = (result.stdout + result.stderr).decode(errors="replace")
            if result.returncode != 0:
                raise RuntimeError(output or f"pktmon exit code {result.returncode}")
            self.capture_active = True
            self.capture_start_button.setEnabled(False)
            self.capture_stop_button.setEnabled(True)
            self.packet_text.appendPlainText("PktMonキャプチャを開始しました。")
            log_event("capture", "PktMon capture started")
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, f"キャプチャ開始に失敗しました。\n{exc}")

    def stop_capture(self):
        if not self.capture_active or not self.capture_etl:
            return
        try:
            stopped = run_command(["pktmon", "stop"], timeout=20)
            if stopped.returncode != 0:
                detail = (stopped.stdout + stopped.stderr).decode(errors="replace")
                raise RuntimeError(detail or "pktmon stop failed")
            pcap_path = self.capture_etl.with_suffix(".pcapng")
            converted = run_command([
                "pktmon", "etl2pcap", str(self.capture_etl), "--out", str(pcap_path)
            ], timeout=30)
            if converted.returncode != 0 or not pcap_path.exists():
                detail = (converted.stdout + converted.stderr).decode(errors="replace")
                raise RuntimeError(detail or "PCAPNG conversion failed")
            summary = self.analyze_pcap(str(pcap_path))
            self.packet_text.appendPlainText(summary)
            log_event("capture", "PktMon capture stopped and metadata analyzed")
            # Raw capture files can contain payload fragments. Remove them after metadata extraction.
            for path in (self.capture_etl, pcap_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        except Exception as exc:
            QMessageBox.critical(self, APP_NAME, f"停止・解析に失敗しました。\n{exc}")
        finally:
            self.capture_active = False
            self.capture_start_button.setEnabled(True)
            self.capture_stop_button.setEnabled(False)

    def import_pcap(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "PCAP/PCAPNGを選択", str(Path.home()),
            "Packet capture (*.pcap *.pcapng *.cap);;All files (*.*)"
        )
        if path:
            self.packet_text.appendPlainText(self.analyze_pcap(path))

    def analyze_pcap(self, path: str) -> str:
        try:
            from scapy.all import PcapReader, IP, IPv6, TCP, UDP, DNS, DNSQR
        except Exception as exc:
            return f"Scapyを読み込めません: {exc}"
        count = 0
        dns_names = set()
        http_urls = set()
        endpoints = set()
        try:
            with PcapReader(path) as reader:
                for packet in reader:
                    count += 1
                    src = dst = "?"
                    if packet.haslayer(IP):
                        src, dst = packet[IP].src, packet[IP].dst
                    elif packet.haslayer(IPv6):
                        src, dst = packet[IPv6].src, packet[IPv6].dst
                    sport = dport = None
                    if packet.haslayer(TCP):
                        sport, dport = int(packet[TCP].sport), int(packet[TCP].dport)
                    elif packet.haslayer(UDP):
                        sport, dport = int(packet[UDP].sport), int(packet[UDP].dport)
                    if sport is not None:
                        endpoints.add(f"{src}:{sport} -> {dst}:{dport}")
                    if packet.haslayer(DNS) and packet[DNS].qr == 0 and packet.haslayer(DNSQR):
                        qname = packet[DNSQR].qname
                        if isinstance(qname, bytes):
                            qname = qname.decode(errors="replace")
                        dns_names.add(str(qname).rstrip("."))
                    if packet.haslayer(TCP) and (dport == 80 or sport == 80):
                        raw = bytes(packet[TCP].payload)[:2048]
                        first = raw.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
                        host_match = re.search(rb"(?im)^Host:\s*([^\r\n]+)", raw)
                        if host_match and first.startswith(("GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ")):
                            host = host_match.group(1).decode("latin-1", errors="replace").strip()
                            target = first.split(" ")
                            if len(target) >= 2:
                                http_urls.add(f"http://{host}{target[1]}")
        except Exception as exc:
            return f"PCAP解析エラー: {exc}"
        lines = [
            f"解析ファイル: {Path(path).name}",
            f"パケット数: {count}",
            "",
            "DNS問い合わせ（重複除去）:"
        ]
        lines.extend(f"  {name}" for name in sorted(dns_names)[:300] or ["（検出なし）"])
        lines.extend(["", "平文HTTP URL（リクエスト行とHostが取得できたもの）:"])
        lines.extend(f"  {url}" for url in sorted(http_urls)[:300] or ["（検出なし）"])
        for name in sorted(dns_names):
            log_event("dns_query", name)
        for url in sorted(http_urls):
            log_event("http_url", url)
        lines.extend([
            "",
            "通信エンドポイント例:",
            *[f"  {item}" for item in sorted(endpoints)[:100]],
            "",
            "観測したDNS問い合わせ・平文HTTP URLはローカルSQLiteのイベント履歴に保存しました。",
            "制約: HTTPSのURLパス・本文・フォーム入力は表示・保存しません。DNSやTLS情報も暗号化方式、ECH、観測点などにより欠落します。"
        ])
        return "\n".join(lines)


    def closeEvent(self, event):
        try:
            if self.awareness_portal:
                self.awareness_portal.stop()
        finally:
            event.accept()


def run_smoke_test():
    from core import format_bytes, quota_exceeded
    from security_lab import password_strength, toy_dictionary_demo, require_private_ip
    from awareness import build_training_email

    assert format_bytes(1024) == "1.0 KB"
    assert quota_exceeded(1024 * 1024, 1)
    assert password_strength("password")["score"] < 4
    assert toy_dictionary_demo("password")["matched"]
    assert require_private_ip("127.0.0.1") == "127.0.0.1"
    msg = build_training_email("ci@example.test", "http://127.0.0.1:12345/demo")
    assert msg["X-Lab-Training"] == "authorized-awareness-exercise"


def main():
    if "--smoke-test" in sys.argv:
        run_smoke_test()
        return 0
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
