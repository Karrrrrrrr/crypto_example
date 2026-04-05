"""
加密函数测试用例
运行方式: pytest test_crypto.py -v
"""

import os
import base64
import pytest
from Crypto.PublicKey import RSA
from crypto_example import (
    generate_rsa_keypair,
    rsa_encrypt_oaep,
    rsa_decrypt_oaep,
    rsa_sign_pkcs1v15,
    rsa_verify_pkcs1v15,
    aes_encrypt_gcm,
    aes_decrypt_gcm,
)


class TestRSA:
    """RSA 加解密测试"""

    def test_generate_keypair(self):
        """测试密钥对生成"""
        pub_key, priv_key = generate_rsa_keypair(2048)
        assert pub_key != ""
        assert priv_key != ""
        assert "PUBLIC KEY" in pub_key
        assert "PRIVATE KEY" in priv_key
        print(f"\nRSA 密钥对生成成功")

    def test_encrypt_oaep(self):
        """测试 RSA-OAEP 加密/解密"""
        pub_key, priv_key = generate_rsa_keypair(2048)
        data = b"Hello, RSA-OAEP encryption!"
        encrypted = rsa_encrypt_oaep(data, pub_key)
        assert encrypted != ""
        print(f"\n加密结果: {encrypted[:50]}...")

        decrypted = rsa_decrypt_oaep(encrypted, priv_key)
        assert decrypted == data
        print(f"解密结果: {decrypted.decode()}")

    def test_sign_pkcs1v15(self):
        """测试 RSA-PKCS1v15 签名/验签"""
        pub_key, priv_key = generate_rsa_keypair(2048)
        message = "Hello, RSA Sign!"
        sign = rsa_sign_pkcs1v15(message, priv_key)
        assert sign != ""
        print(f"\n签名: {sign[:50]}...")

        valid = rsa_verify_pkcs1v15(message, sign, pub_key)
        assert valid is True
        print(f"验签结果: {valid}")

    def test_pkcs1_format(self):
        """测试 PKCS#1 格式密钥 (BEGIN RSA PRIVATE KEY)"""
        # 生成 PKCS#1 格式密钥
        key = RSA.generate(2048)
        priv_key_pkcs1 = key.export_key(format='PEM', pkcs=1)
        pub_key_pkcs1 = key.publickey().export_key(format='PEM', pkcs=1)

        assert "BEGIN RSA PRIVATE KEY" in priv_key_pkcs1
        assert "BEGIN RSA PUBLIC KEY" in pub_key_pkcs1

        data = b"Hello, PKCS#1 test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs1)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs1)
        assert decrypted == data
        print(f"\nPKCS#1 格式: 加密/解密 OK")

        sign = rsa_sign_pkcs1v15("Test message", priv_key_pkcs1)
        valid = rsa_verify_pkcs1v15("Test message", sign, pub_key_pkcs1)
        assert valid is True
        print(f"PKCS#1 格式: 签名/验签 OK")

    def test_pkcs8_format(self):
        """测试 PKCS#8 格式密钥 (BEGIN PRIVATE KEY)"""
        # 生成 PKCS#8 格式密钥
        key = RSA.generate(2048)
        priv_key_pkcs8 = key.export_key(format='PEM', pkcs=8)
        pub_key_pkcs8 = key.publickey().export_key(format='PEM', pkcs=8)

        assert "BEGIN PRIVATE KEY" in priv_key_pkcs8
        assert "BEGIN PUBLIC KEY" in pub_key_pkcs8

        data = b"Hello, PKCS#8 test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs8)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs8)
        assert decrypted == data
        print(f"\nPKCS#8 格式: 加密/解密 OK")

        sign = rsa_sign_pkcs1v15("Test message", priv_key_pkcs8)
        valid = rsa_verify_pkcs1v15("Test message", sign, pub_key_pkcs8)
        assert valid is True
        print(f"PKCS#8 格式: 签名/验签 OK")

    def test_cross_format(self):
        """测试跨格式: PKCS#8 公钥 + PKCS#1 私钥"""
        key = RSA.generate(2048)
        priv_key_pkcs1 = key.export_key(format='PEM', pkcs=1)
        pub_key_pkcs8 = key.publickey().export_key(format='PEM', pkcs=8)

        data = b"Hello, cross-format test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs8)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs1)
        assert decrypted == data
        print(f"\n跨格式: PKCS#8 公钥 + PKCS#1 私钥 OK")


class TestAES:
    """AES 加解密测试"""

    def test_encrypt_gcm(self):
        """测试 AES-GCM 加密/解密"""
        key = b"12345678901234567890123456789012"  # 32 字节密钥
        nonce = os.urandom(12)  # 12 字节随机数
        plaintext = "Hello, AES-GCM encryption!"

        ciphertext = aes_encrypt_gcm(plaintext, key, nonce)
        assert ciphertext != ""
        print(f"\n加密结果: {ciphertext[:50]}...")

        decrypted = aes_decrypt_gcm(ciphertext, key, nonce)
        assert decrypted.decode() == plaintext
        print(f"解密结果: {decrypted.decode()}")
