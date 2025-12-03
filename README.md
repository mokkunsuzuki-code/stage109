# Stage109 – QSP-108 Network Integration

Stage109 では、Stage108 で作成した  
**量子安全プロトコル QSP-108（HKDF + AES-256-GCM）** を  
実際のネットワーク通信（TCPソケット）に統合しました。

---

## 🔐 やっていること

- QSP-108 でメッセージを暗号化（クライアント側）
- 暗号データを JSON でシリアライズ
- TCPソケットでサーバーへ送信
- サーバー側で QSP-108 による復号
- 改ざん検知付き（AES-GCM の認証タグ）

---

## 📁 フォルダ構成

```text
stage109/
 ├── qsp_108_protocol.py   # Stage108 のプロトコル本体（HKDF + AES-GCM）
 ├── server109.py          # サーバー（暗号データを受信して復号）
 ├── client109.py          # クライアント（平文を暗号化して送信）
 ├── run_demo109.py        # 実行手順のガイド（printのみ）
 └── README.md
▶ 実行方法
1. サーバーを起動（ターミナル1）
bash
コードをコピーする
cd stage109
python3 server109.py
2. クライアントを起動（ターミナル2）
bash
コードをコピーする
cd stage109
python3 client109.py
サーバー側のターミナルに以下のように表示されれば成功です：

text
コードをコピーする
[SERVER] Decrypted message: これは Stage109 の暗号通信テストです。
🧠 技術ポイント
量子安全プロトコル QSP-108 をネットワーク層に統合

暗号レイヤーと通信レイヤーを分離したクリーンなアーキテクチャ

QKD で共有された鍵を想定した「共通鍵 DEMO_QKD_KEY」を使用

AES-256-GCM + HKDF-SHA256 + AAD によるプロトコル安全性

📜 License (MIT)
MIT License

Copyright (c) 2025

※ プロジェクト全体の LICENSE に従います。

yaml
コードをコピーする

---

## ② GitHub に上げるターミナルコマンド（https 付き・一発で）

> ❗**ここが前にトラブったところなので、全部 https 付きで書きます。**

1. **プロジェクトのルートフォルダへ移動**

あなたの QKD プロジェクトのルート（`stage108` や `stage99` も並んでいる場所）に移動：

```bash
cd ~/Desktop/test
（※ 実際のパスが違えば、あなたの環境に合わせてください）

