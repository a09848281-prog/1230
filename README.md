# Lab WiFi Manager Pro

Windows 11向けのローカルネットワーク管理・セキュリティ研究デスクトップアプリです。

## Windows EXEのダウンロード
1. GitHubリポジトリの **Actions** を開きます。
2. **Build Windows EXE** の最新成功実行を選択します。
3. **Artifacts** の `LabWiFiManager-Windows-EXE` をクリックします。
4. ZIPを展開して `LabWiFiManager.exe` を起動します。

利用者PCにPython、Linux、Nmapをインストールする必要はありません。PythonとPyInstallerはGitHub ActionsのWindowsビルド環境だけで使用します。

## 実装済み
- PySide6によるWindowsデスクトップGUI（ダークテーマ）
- ネットワークアダプター・Windows WLANインターフェース情報
- ホストPC自身の送受信量と速度
- Windows ARP近隣キャッシュ表示
- PktMonによるパケットキャプチャ開始・停止とPCAPNG変換（管理者権限が必要）
- PCAP/PCAPNGのDNS問い合わせ、平文HTTP URL、IP/ポート情報のオフライン解析
- SQLiteによるイベント・端末別ポリシー保存
- プライベートIP/localhostに限定した低負荷TCPポート確認（最大32ポート）
- プライベート検証サイトのHTTPセキュリティヘッダー監査（リダイレクト追跡なし、TLS証明書検証あり）
- パスワード強度チェック（入力値は保存・ログ記録しない）
- 固定デモ候補のみを使った辞書照合学習（外部ハッシュの取り込み・アカウントへの試行は不可）
- localhost限定の人的要因訓練ページ、訓練メールのEML出力、localhost:1025メール受信箱へのテスト送信
- GitHub Actionsでのユニットテスト、PyInstaller EXE作成、凍結EXEスモークテスト

## まだ未実装・制約
- Windows Mobile Hotspotの起動・停止とクライアント管理APIへの完全接続
- 端末別の帯域制限・通信量超過時の遮断・BANの実際の強制適用
- ネットワーク全体のCaptive Portal/HTTP転送
- リアルタイムの端末別通信量
- Evil Twin/ARP/DNS異常の高度な検知エンジン
- SMTP外部送信。訓練メールはEML出力またはlocalhost SMTPテストサーバーのみ
- John the Ripperのような任意ハッシュの総当たり・辞書攻撃やログイン先への総当たり

端末別の速度制限・通信量上限・BAN値は現時点ではポリシーとしてSQLiteに保存するだけで、汎用Windows Mobile Hotspotで適用済みとは表示しません。ルーター/AP側に制御APIがある場合は、対応するバックエンドを別途実装する必要があります。

## HTTPSとプライバシー
- DNS問い合わせで観測できたドメイン、平文HTTPのHostとリクエストパスを表示します。
- HTTPSの暗号化された本文、フォーム内容、完全なURLパスは通常取得できません。TLSメタデータの可視性も環境依存です。
- 他人の入力文字を盗み取るキーロガーや認証情報収集機能はありません。
- 訓練ページは127.0.0.1にのみバインドし、実際のパスワードを受け取りません。
- Web監査とポート確認はプライベートIP/localhostに限定します。

## Windowsでの開発者向け実行
~~~powershell
python -m pip install -r requirements.txt
python app.py
python -m pytest -q
~~~

利用者はActionsで生成されたEXEだけを使えます。

## CIのテスト設定
`pytest.ini` でリポジトリ直下をPython import pathに設定し、Windows runnerでユニットテスト後にEXEを生成・起動確認します。

Final Windows CI check: ensure the current main-branch source passes all regression tests, EXE packaging, and frozen executable smoke test.
