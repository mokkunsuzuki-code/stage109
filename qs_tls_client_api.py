# qs_tls_client_api.py
#
# QS-TLS Stage107 Client API
# - サーバーとハンドシェイクして AES-256-GCM セッション鍵を確立
# - アプリ側は QSTLSClient クラスとして簡単に使える
#
# © 2025 Motohiro Suzuki

import socket
import threading
import queue
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

from crypto_utils import load_qkd_key, derive_shared_secret, derive_hybrid_aes_key
from qs_tls_common import send_record, recv_record


HOST = "127.0.0.1"
PORT = 50707  # サーバーAPI と同じポート番号


class QSTLSClient:
    """
    QS-TLS クライアント API
    使い方:
        client = QSTLSClient()
        client.connect()
        client.send_message("hello")
        msg = client.recv_message(timeout=1.0)
        client.close()
    """

    def __init__(self, host: str = HOST, port: int = PORT):
        self.host = host
        self.port = port
        self._sock = None
        self._aes_key = None
        self._recv_thread = None
        self._recv_queue = queue.Queue()
        self._running = False

    # ---------- パブリックAPI ----------

    def connect(self):
        """
        サーバーへ接続し、ハンドシェイクを行って暗号セッションを開始。
        """
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.connect((self.host, self.port))
        print(f"[QSTLSClient] Connected to {self.host}:{self.port}")

        # ハンドシェイク
        self._aes_key = self._perform_handshake_client(self._sock)
        self._running = True

        # 受信スレッド開始
        self._recv_thread = threading.Thread(target=self._recv_loop, daemon=True)
        self._recv_thread.start()

    def send_message(self, text: str) -> None:
        """
        サーバーへプレーンテキストメッセージを送信（内部で暗号化）。
        """
        if not self._running or self._sock is None or self._aes_key is None:
            raise RuntimeError("Client is not connected or no active session.")

        msg = {
            "type": "chat",
            "payload": {
                "text": text,
            },
        }
        send_record(self._sock, self._aes_key, msg)

    def recv_message(self, timeout: Optional[float] = None) -> Optional[str]:
        """
        サーバーからのメッセージを1件取得。
        timeout 秒待っても来なければ None。
        """
        if not self._running:
            return None
        try:
            return self._recv_queue.get(timeout=timeout)
        except queue.Empty:
            return None

    def close(self):
        """
        セッション終了処理。
        """
        self._running = False
        try:
            if self._sock and self._aes_key:
                quit_msg = {
                    "type": "quit",
                    "payload": {},
                }
                send_record(self._sock, self._aes_key, quit_msg)
        except Exception:
            pass

        if self._sock:
            self._sock.close()
            self._sock = None

        print("[QSTLSClient] Closed.")

    # ---------- 内部実装 ----------

    def _perform_handshake_client(self, sock) -> bytes:
        """
        クライアント側ハンドシェイク:
          1) サーバー公開鍵(X25519)を受信
          2) 自分の公開鍵を送信
          3) 共有秘密 + QKD鍵 → HKDF → AES鍵
        """
        print("[QSTLSClient] Handshake: start")

        # サーバー公開鍵を受信
        server_pub_bytes = self._recv_exact(sock, 32)
        if not server_pub_bytes:
            raise ConnectionError("Failed to receive server public key")
        print("[QSTLSClient] Received server X25519 public key")

        # クライアント X25519 鍵ペア生成
        client_priv = x25519.X25519PrivateKey.generate()
        client_pub_bytes = client_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

        # 公開鍵をサーバーへ送信
        sock.sendall(client_pub_bytes)
        print("[QSTLSClient] Sent client X25519 public key")

        # 共有秘密
        shared_secret = derive_shared_secret(client_priv, server_pub_bytes)

        # QKD鍵 + 共有秘密 から AES鍵を導出
        qkd_key = load_qkd_key()
        aes_key = derive_hybrid_aes_key(qkd_key, shared_secret)
        print("[QSTLSClient] Handshake complete. AES session key derived.")
        return aes_key

    def _recv_loop(self):
        """
        サーバーからのメッセージ受信ループ。
        """
        while self._running and self._sock and self._aes_key:
            try:
                msg = recv_record(self._sock, self._aes_key)
            except Exception as e:
                print("[QSTLSClient] Error in recv_loop:", e)
                break

            mtype = msg.get("type")
            payload = msg.get("payload", {})

            if mtype == "chat":
                text = payload.get("text", "")
                print(f"[QSTLSClient] Received chat: {text}")
                self._recv_queue.put(text)
            elif mtype == "quit":
                print("[QSTLSClient] Server requested quit.")
                break
            else:
                print("[QSTLSClient] Unknown message type:", mtype)

        self._running = False
        if self._sock:
            self._sock.close()
            self._sock = None
        print("[QSTLSClient] recv_loop terminated.")

    def _recv_exact(self, sock, size: int) -> bytes:
        data = b""
        while len(data) < size:
            chunk = sock.recv(size - len(data))
            if not chunk:
                return b""
            data += chunk
        return data
