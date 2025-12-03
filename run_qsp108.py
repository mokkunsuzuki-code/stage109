"""
run_qsp108.py
Stage108：QKD（段階107）＋ QSP-108 （世界標準暗号）を統合して実行する。
"""

from qsp_108_protocol import (
    qsp108_encrypt,
    qsp108_decrypt,
    simulate_qkd_key
)

def run_qsp108_demo():
    print("===== Stage108：QSP-108 デモ開始 =====")

    # 1. QKDで共有された鍵を取得（段階107の代わりに simulate）
    qkd_shared_key = simulate_qkd_key(64)
    print(f"[INFO] QKD鍵を取得: {len(qkd_shared_key)} bytes")

    # 2. 平文メッセージ
    message = "これは Stage108 (QSP-108) の暗号化テストです。"
    plaintext = message.encode("utf-8")
    print(f"[INFO] 平文: {message}")

    # 3. 暗号化
    cipher_obj = qsp108_encrypt(
        qkd_key=qkd_shared_key,
        plaintext=plaintext,
        role="alice",
        purpose="stage108_demo"
    )
    print("\n=== 暗号化データ ===")
    print(cipher_obj.to_json())

    # 4. 復号（Bob側）
    print("\n[BOB] 復号します...")
    recovered = qsp108_decrypt(qkd_key=qkd_shared_key, cipher_obj=cipher_obj)
    print("[RESULT] 復号結果:", recovered.decode("utf-8"))

    print("\n===== Stage108：QSP-108 デモ完了 =====")


if __name__ == "__main__":
    run_qsp108_demo()
