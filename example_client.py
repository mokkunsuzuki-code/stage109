# example_client.py
#
# QS-TLS Stage107 Client API の使い方サンプル
#
# © 2025 Motohiro Suzuki

from qs_tls_client_api import QSTLSClient


def main():
    client = QSTLSClient()
    client.connect()

    print("=== QS-TLS Client started ===")
    print("メッセージを入力してください。/quit で終了。")

    try:
        while True:
            text = input("あなた > ").strip()
            if text == "/quit":
                break
            if text:
                client.send_message(text)

            # 非同期でサーバーからメッセージが来ているか確認（オプション）
            reply = client.recv_message(timeout=0.1)
            if reply is not None:
                print(f"[App(Client)] Server says: {reply}")
    except KeyboardInterrupt:
        print("\n[App(Client)] KeyboardInterrupt")
    finally:
        client.close()


if __name__ == "__main__":
    main()
