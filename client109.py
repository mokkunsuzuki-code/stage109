# client109.py
import socket
from qsp_108_protocol import qsp108_encrypt

HOST = "127.0.0.1"
PORT = 5009

# デモ用の「共有QKD鍵」
# ※ server109.py 側でも「全く同じ」定数を使ってください
DEMO_QKD_KEY = b"QSP-108-DEMO-KEY-" * 4  # 68 bytes

def run_client():
    print("[CLIENT] Stage109 client started.")

    # 平文メッセージ
    message = "これは Stage109 の暗号通信テストです。"
    plaintext = message.encode("utf-8")
    print("[CLIENT] Plaintext:", message)

    # QSP-108 で暗号化
    cipher_obj = qsp108_encrypt(
        qkd_key=DEMO_QKD_KEY,
        plaintext=plaintext,
        role="client",
        purpose="stage109_demo",
    )

    # JSON 文字列に変換
    json_data = cipher_obj.to_json().encode("utf-8")

    # サーバーに送信
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        print(f"[CLIENT] Connecting to {HOST}:{PORT} ...")
        s.connect((HOST, PORT))
        s.sendall(json_data)
        print("[CLIENT] Encrypted data sent.")

        # サーバーからの返信を受信
        response = s.recv(1024)
        print("[CLIENT] Server reply:", response.decode("utf-8"))


if __name__ == "__main__":
    run_client()
