# example_server.py
#
# QS-TLS Stage107 Server API の使い方サンプル
#
# © 2025 Motohiro Suzuki

from qs_tls_server_api import QSTLSServer


def main():
    server = QSTLSServer()
    server.start()  # クライアントが接続してくるまで待機

    print("=== QS-TLS Server started ===")
    print("クライアントからのメッセージを待ち受けます。Ctrl+C で終了。")

    try:
        while True:
            msg = server.recv_message(timeout=1.0)
            if msg is not None:
                print(f"[App(Server)] Client says: {msg}")
                # 必要なら返信
                # server.send_message(f"Echo: {msg}")
    except KeyboardInterrupt:
        print("\n[App(Server)] KeyboardInterrupt, closing server...")
    finally:
        server.close()


if __name__ == "__main__":
    main()
