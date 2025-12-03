# qs_tls_common.py
#
# QS-TLS Stage107 共通レコード層
# - AES-256-GCM による暗号化/復号
# - 長さプレフィックス付きレコード送受信
#
# © 2025 Motohiro Suzuki

import json
import os
import struct
from typing import Dict, Any
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_message(key: bytes, message: Dict[str, Any]) -> bytes:
    """
    message(dict) を JSON にして AES-GCM で暗号化。
    戻り値: nonce(12byte) + ciphertext
    """
    aes = AESGCM(key)
    nonce = os.urandom(12)
    plaintext = json.dumps(message).encode("utf-8")
    ciphertext = aes.encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_message(key: bytes, data: bytes) -> Dict[str, Any]:
    """
    nonce(12) + ciphertext を復号して dict を返す。
    """
    if len(data) < 12:
        raise ValueError("data too short")
    nonce = data[:12]
    ciphertext = data[12:]
    aes = AESGCM(key)
    plaintext = aes.decrypt(nonce, ciphertext, None)
    return json.loads(plaintext.decode("utf-8", errors="replace"))


def send_record(sock, key: bytes, message: Dict[str, Any]) -> None:
    """
    [4byte length][nonce+ciphertext] 形式で1レコード送信
    """
    enc = encrypt_message(key, message)
    header = struct.pack("!I", len(enc))
    sock.sendall(header + enc)


def recv_record(sock, key: bytes) -> Dict[str, Any]:
    """
    1レコード受信して dict を返す。
    """
    header = _recv_exact(sock, 4)
    if not header:
        raise ConnectionError("socket closed while reading length")
    (length,) = struct.unpack("!I", header)
    if length <= 0:
        raise ValueError("invalid record length")

    enc = _recv_exact(sock, length)
    if not enc:
        raise ConnectionError("socket closed while reading payload")

    return decrypt_message(key, enc)


def _recv_exact(sock, size: int) -> bytes:
    """
    指定バイト数きっちり受信するヘルパー。
    """
    chunks = []
    total = 0
    while total < size:
        chunk = sock.recv(size - total)
        if not chunk:
            return b""
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)
