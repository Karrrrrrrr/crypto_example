"""
AES encryption/decryption example in Python
Uses pycryptodome library
"""

import base64
import os
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def aes_encrypt(plaintext: bytes, key: bytes) -> str:
    """Encrypt plaintext using AES-256-CFB"""
    cipher = AES.new(key, AES.MODE_CFB)
    ciphertext = cipher.encrypt(plaintext)
    # Prepend IV to ciphertext
    return base64.b64encode(cipher.iv + ciphertext).decode()


def aes_decrypt(ciphertext_str: str, key: bytes) -> bytes:
    """Decrypt ciphertext using AES-256-CFB"""
    ciphertext = base64.b64decode(ciphertext_str)
    iv = ciphertext[:AES.block_size]
    cipher = AES.new(key, AES.MODE_CFB, iv=iv)
    return cipher.decrypt(ciphertext[AES.block_size:])


def main():
    key = get_random_bytes(32)  # 32 bytes for AES-256
    plaintext = b"Hello, AES encryption!"
    print(f'aes, key={key}')

    encrypted = aes_encrypt(plaintext, key)
    print(f"AES Encrypted: {encrypted}")

    decrypted = aes_decrypt(encrypted, key)
    print(f"AES Decrypted: {decrypted.decode()}")


if __name__ == "__main__":
    main()
