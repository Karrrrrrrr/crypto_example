"""
Crypto examples in Python
Supports: RSA-OAEP, RSA-PKCS1v15, AES-GCM
"""

import base64
import os
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


# ============ RSA OAEP 加密/解密 ============

def rsa_encrypt_oaep(data: bytes, public_key_pem: str) -> str:
    """RSA OAEP 加密"""
    key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    encrypted = cipher.encrypt(data)
    return base64.b64encode(encrypted).decode()


def rsa_decrypt_oaep(base64_data: str, private_key_pem: str) -> bytes:
    """RSA OAEP 解密"""
    key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    data = base64.b64decode(base64_data)
    return cipher.decrypt(data)


# ============ RSA PKCS1v15 签名/验签 ============

def rsa_sign_pkcs1v15(data: str, private_key_pem: str) -> str:
    """RSA PKCS1v15 签名"""
    key = RSA.import_key(private_key_pem)
    h = SHA256.new(data.encode())
    signature = pkcs1_15.new(key).sign(h)
    return base64.b64encode(signature).decode()


def rsa_verify_pkcs1v15(data: str, base64_sign: str, public_key_pem: str) -> bool:
    """RSA PKCS1v15 验签"""
    try:
        key = RSA.import_key(public_key_pem)
        h = SHA256.new(data.encode())
        signature = base64.b64decode(base64_sign)
        pkcs1_15.new(key).verify(h, signature)
        return True
    except Exception:
        return False


# ============ AES-GCM 加密/解密 ============

def aes_encrypt_gcm(plaintext: str, key: bytes, nonce: bytes) -> str:
    """AES-GCM 加密"""
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
    return base64.b64encode(ciphertext).decode()


def aes_decrypt_gcm(base64_ciphertext: str, key: bytes, nonce: bytes) -> bytes:
    """AES-GCM 解密"""
    ciphertext = base64.b64decode(base64_ciphertext)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt(ciphertext)


# ============ 密钥生成 ============

def generate_rsa_keypair(bits: int = 2048) -> tuple:
    """生成 RSA 密钥对"""
    key = RSA.generate(bits)
    private_key_pem = key.export_key()
    public_key_pem = key.publickey().export_key()
    return public_key_pem.decode(), private_key_pem.decode()


# ============ Demo ============

def main():
    print("=== Crypto Examples in Python ===")
    print()

    # 1. 生成 RSA 密钥对
    print("--- RSA Key Pair Generation ---")
    pub_key, priv_key = generate_rsa_keypair(2048)
    print("RSA Key Pair generated successfully")

    # 2. RSA OAEP 加密/解密
    print()
    print("--- RSA-OAEP Encrypt/Decrypt ---")
    data = b"Hello, RSA-OAEP encryption!"
    encrypted = rsa_encrypt_oaep(data, pub_key)
    print(f"Encrypted: {encrypted[:50]}...")

    decrypted = rsa_decrypt_oaep(encrypted, priv_key)
    print(f"Decrypted: {decrypted.decode()}")

    # 3. RSA PKCS1v15 签名/验签
    print()
    print("--- RSA-PKCS1v15 Sign/Verify ---")
    sign = rsa_sign_pkcs1v15("Hello, RSA Sign!", priv_key)
    print(f"Signature: {sign[:50]}...")

    valid = rsa_verify_pkcs1v15("Hello, RSA Sign!", sign, pub_key)
    print(f"Signature valid: {valid}")

    # 4. AES-GCM 加密/解密
    print()
    print("--- AES-GCM Encrypt/Decrypt ---")
    aes_key = b"12345678901234567890123456789012"  # 32 bytes
    nonce = os.urandom(12)  # 12 bytes for GCM

    plaintext = "Hello, AES-GCM encryption!"
    ciphertext = aes_encrypt_gcm(plaintext, aes_key, nonce)
    print(f"Encrypted: {ciphertext[:50]}...")

    decrypted_aes = aes_decrypt_gcm(ciphertext, aes_key, nonce)
    print(f"Decrypted: {decrypted_aes.decode()}")


if __name__ == "__main__":
    main()
