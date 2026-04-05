"""
加密示例 - Python 实现
支持: RSA-OAEP, RSA-PKCS1v15, AES-GCM
"""

import base64
import os
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15


# ============ RSA OAEP 加密/解密 ============

def rsa_encrypt_oaep(data: bytes, public_key_pem: str) -> str:
    """
    RSA OAEP 加密
    自动支持 PKCS#1 (BEGIN RSA PUBLIC KEY) 和 PKCS#8 (BEGIN PUBLIC KEY) 格式的公钥
    返回 Base64 编码的密文
    """
    key = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    encrypted = cipher.encrypt(data)
    return base64.b64encode(encrypted).decode()


def rsa_decrypt_oaep(base64_data: str, private_key_pem: str) -> bytes:
    """
    RSA OAEP 解密
    自动支持 PKCS#1 (BEGIN RSA PRIVATE KEY) 和 PKCS#8 (BEGIN PRIVATE KEY) 格式的私钥
    输入为 Base64 编码的密文
    """
    key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(key, hashAlgo=SHA256)
    data = base64.b64decode(base64_data)
    return cipher.decrypt(data)


# ============ RSA PKCS1v15 签名/验签 ============

def rsa_sign_pkcs1v15(data: str, private_key_pem: str) -> str:
    """
    RSA PKCS1v15 签名
    自动支持 PKCS#1 和 PKCS#8 格式的私钥
    返回 Base64 编码的签名
    """
    key = RSA.import_key(private_key_pem)
    h = SHA256.new(data.encode())
    signature = pkcs1_15.new(key).sign(h)
    return base64.b64encode(signature).decode()


def rsa_verify_pkcs1v15(data: str, base64_sign: str, public_key_pem: str) -> bool:
    """
    RSA PKCS1v15 验签
    自动支持 PKCS#1 和 PKCS#8 格式的公钥
    返回验签是否成功
    """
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
    """
    AES-GCM 加密（带认证加密）
    key: 32 字节密钥
    nonce: 12 字节随机数（每次加密应使用新的随机 nonce）
    返回 Base64 编码的密文
    """
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode())
    return base64.b64encode(ciphertext).decode()


def aes_decrypt_gcm(base64_ciphertext: str, key: bytes, nonce: bytes) -> bytes:
    """
    AES-GCM 解密（带认证加密）
    key: 32 字节密钥
    nonce: 12 字节随机数（必须与加密时使用的 nonce 相同）
    base64_ciphertext: Base64 编码的密文
    """
    ciphertext = base64.b64decode(base64_ciphertext)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt(ciphertext)


# ============ 密钥生成 ============

def generate_rsa_keypair(bits: int = 2048) -> tuple:
    """
    生成 RSA 密钥对
    默认生成 PKCS#8 格式（兼容性更好）
    返回: (公钥 PEM, 私钥 PEM)
    """
    key = RSA.generate(bits)
    private_key_pem = key.export_key()
    public_key_pem = key.publickey().export_key()
    return public_key_pem.decode(), private_key_pem.decode()


# ============ 示例 ============

def main():
    print("=== Python 加密示例 ===")
    print()

    # 1. 生成 RSA 密钥对
    print("--- RSA 密钥对生成 ---")
    pub_key, priv_key = generate_rsa_keypair(2048)
    print("RSA 密钥对生成成功")

    # 2. RSA OAEP 加密/解密
    print()
    print("--- RSA-OAEP 加密/解密 ---")
    data = b"Hello, RSA-OAEP encryption!"
    encrypted = rsa_encrypt_oaep(data, pub_key)
    print(f"加密结果: {encrypted[:50]}...")

    decrypted = rsa_decrypt_oaep(encrypted, priv_key)
    print(f"解密结果: {decrypted.decode()}")

    # 3. RSA PKCS1v15 签名/验签
    print()
    print("--- RSA-PKCS1v15 签名/验签 ---")
    sign = rsa_sign_pkcs1v15("Hello, RSA Sign!", priv_key)
    print(f"签名: {sign[:50]}...")

    valid = rsa_verify_pkcs1v15("Hello, RSA Sign!", sign, pub_key)
    print(f"验签结果: {valid}")

    # 4. AES-GCM 加密/解密
    print()
    print("--- AES-GCM 加密/解密 ---")
    aes_key = b"12345678901234567890123456789012"  # 32 字节密钥
    nonce = os.urandom(12)  # 12 字节随机数

    plaintext = "Hello, AES-GCM encryption!"
    ciphertext = aes_encrypt_gcm(plaintext, aes_key, nonce)
    print(f"加密结果: {ciphertext[:50]}...")

    decrypted_aes = aes_decrypt_gcm(ciphertext, aes_key, nonce)
    print(f"解密结果: {decrypted_aes.decode()}")


if __name__ == "__main__":
    main()
