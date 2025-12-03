# server109.py
import socket
from qsp_108_protocol import qsp108_decrypt, QSP108Ciphertext

HOST = "127.0.0.1"
PORT = 5009

# クライアントと共有するデモ用QKD鍵
# client109.py の DEMO_QKD_KEY と完全に同じにすること！
DEMO_QKD_KEY = b"QSP-108-DEMO-KEY-" * 4  # 68 bytes

def run_server():
    print("[SERVER] Stage109 server started.")
    print("[SERVER] Waiting for client...")

    # 実際のQKDではここで鍵を共有済みとみなす
    qkd_key = DEMO_QKD_KEY

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen(1)

        conn, addr = s.accept()
        with conn:
            print(f"[SERVER] Client connected: {addr}")

            # クライアントから暗号データ(JSON)を受信
            data = conn.recv(1000000).decode("utf-8")
            print(f"[SERVER] Received JSON:\n{data}")

            # JSON → QSP108Ciphertext オブジェクトへ変換
            cipher_obj = QSP108Ciphertext.from_json(data)

            # QSP-108 で復号
            plaintext = qsp108_decrypt(qkd_key, cipher_obj)
            message = plaintext.decode("utf-8")
            print(f"[SERVER] Decrypted message: {message}")

            # クライアントへ応答
            conn.sendall(b"OK")

if __name__ == "__main__":
    run_server()
