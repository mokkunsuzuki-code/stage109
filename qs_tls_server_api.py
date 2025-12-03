# qs_tls_server_api.py
#
# QS-TLS Stage107 Server API
# - QKD + X25519 + HKDF で AES-256-GCM セッション鍵を生成
# - アプリ側は QSTLSServer クラスを通じて send/recv を行う
#
# © 2025 Motohiro Suzuki

import socket
import threading
import queue
import time
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

from crypto_utils import load_qkd_key, derive_shared_secret, derive_hybrid_aes_key
from qs_tls_common import send_record, recv_record


HOST = "127.0.0.1"
PORT = 50707  # Stage106と被らないよう別ポートにしています


class QSTLSServer:
    """
    QS-TLS サーバー API
    使い方:
        server = QSTLSServer()
        server.start()

        # 別スレッドでクライアントからのメッセージ受信
        msg = server.recv_message(timeout=1.0)

        server.send_message("hello")
        server.close()
    """

    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self._sock = None           # リスニングソケット
        self._conn = None           # クライアントとの接続ソケット
        self._aes_key = None        # AES-256-GCM セッション鍵
        self._recv_thread = None
        self._recv_queue = queue.Queue()
        self._running = False

    # ---------- パブリックAPI ----------

    def start(self):
        """
        サーバーを起動し、1クライアントとの接続を待ち受け→ハンドシェイク→暗号セッション開始。
        ブロッキング（クライアントが来るまで待つ）なので、必要なら別スレッドで呼び出す。
        """
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind((self.host, self.port))
        self._sock.listen(1)
        print(f"[QSTLSServer] Listening on {self.host}:{self.port} ...")

        self._conn, addr = self._sock.accept()
        print(f"[QSTLSServer] Client connected from {addr}")

        # ハンドシェイク（X25519 + QKD + HKDF）
        self._aes_key = self._perform_handshake_server(self._conn)
        self._running = True

        # 受信スレッド開始
        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._recv_thread.start()

    def send_message(self, text: str) -> None:
        """
        クライアントにプレーンテキストメッセージを送信（内部では暗号化）。
        """
        if not self._running or self._conn is None or self._aes_key is None:
            raise RuntimeError("Server is not running or no active session.")

        msg = {
            "type": "chat",
            "payload": {
                "text": text,
            },
        }
        send_record(self._conn, self._aes_key, msg)

    def recv_message(self, timeout: Optional[float] = None) -> Optional[str]:
        """
        クライアントからのメッセージ（text）を1件取得。
        timeout 秒待っても来なければ None を返す。
        """
        if not self._running:
            return None
        try:
            return self._recv_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        """
        セッションとソケットをクリーンに閉じる。
        """
        self._running = False
        try:
            if self._conn and self._aes_key:
                quit_msg = {
                    "type": "quit",
                    "payload": {},
                }
                send_record(self._conn, self._aes_key, quit_msg)
        except Exception:
            pass

        if self._conn:
            self._conn.close()
            self._conn = None

        if self._sock:
            self._sock.close()
            self._sock = None

        print("[QSTLSServer] Closed.")

    # ---------- 内部実装 ----------

    def _perform_handshake_server(self, conn) -> bytes:
        """
        サーバー側ハンドシェイク:
          1) サーバーX25519鍵ペア生成
          2) 公開鍵をクライアントへ送信
          3) クライアント公開鍵を受信
          4) 共有秘密 + QKD鍵 → HKDF → AES鍵
        """
        print("[QSTLSServer] Handshake: start")

        # サーバー X25519 鍵ペア生成
        server_priv = x25519.X25519PrivateKey.generate()
        server_pub_bytes = server_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        # 公開鍵をクライアントへ送信
        conn.sendall(server_pub_bytes)
        print("[QSTLSServer] Sent server X25519 public key")

        # クライアント公開鍵を受信
        client_pub_bytes = self._recv_exact(conn, 32)
        if not client_pub_bytes:
            raise ConnectionError("Failed to receive client public key")
        print("[QSTLSServer] Received client X25519 public key")

        # 共有秘密
        shared_secret = derive_shared_secret(server_priv, client_pub_bytes)

        # QKD鍵 + 共有秘密 から AES鍵を導出
        qkd_key = load_qkd_key()
        aes_key = derive_hybrid_aes_key(qkd_key, shared_secret)
        print("[QSTLSServer] Handshake complete. AES session key derived.")
        return aes_key

    def _recv_loop(self):
        """
        クライアントからのメッセージを受信し、queue に text を詰める。
        """
        while self._running and self._conn and self._aes_key:
            try:
                msg = recv_record(self._conn, self._aes_key)
            except Exception as e:
                print("[QSTLSServer] Error in recv_loop:", e)
                break

            mtype = msg.get("type")
            payload = msg.get("payload", {})

            if mtype == "chat":
                text = payload.get("text", "")
                print(f"[QSTLSServer] Received chat: {text}")
                self._recv_queue.put(text)
            elif mtype == "quit":
                print("[QSTLSServer] Client requested quit.")
                break
            else:
                print("[QSTLSServer] Unknown message type:", mtype)

        self._running = False
        if self._conn:
            self._conn.close()
            self._conn = None
        print("[QSTLSServer] recv_loop terminated.")

    def _recv_exact(self, conn, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = conn.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data
