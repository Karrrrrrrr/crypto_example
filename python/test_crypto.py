"""
Tests for Python crypto functions
Run with: pytest test_crypto.py -v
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
    def test_generate_keypair(self):
        pub_key, priv_key = generate_rsa_keypair(2048)
        assert pub_key != ""
        assert priv_key != ""
        assert "PUBLIC KEY" in pub_key
        assert "PRIVATE KEY" in priv_key
        print(f"\nRSA Key Pair generated successfully")

    def test_encrypt_oaep(self):
        pub_key, priv_key = generate_rsa_keypair(2048)
        data = b"Hello, RSA-OAEP encryption!"
        encrypted = rsa_encrypt_oaep(data, pub_key)
        assert encrypted != ""
        print(f"\nEncrypted: {encrypted[:50]}...")

        decrypted = rsa_decrypt_oaep(encrypted, priv_key)
        assert decrypted == data
        print(f"Decrypted: {decrypted.decode()}")

    def test_sign_pkcs1v15(self):
        pub_key, priv_key = generate_rsa_keypair(2048)
        message = "Hello, RSA Sign!"
        sign = rsa_sign_pkcs1v15(message, priv_key)
        assert sign != ""
        print(f"\nSignature: {sign[:50]}...")

        valid = rsa_verify_pkcs1v15(message, sign, pub_key)
        assert valid is True
        print(f"Signature valid: {valid}")

    def test_pkcs1_format(self):
        """Test with PKCS#1 format keys (BEGIN RSA PRIVATE KEY)"""
        # Generate key in PKCS#1 format
        key = RSA.generate(2048)
        priv_key_pkcs1 = key.export_key(format='PEM', pkcs=1)
        pub_key_pkcs1 = key.publickey().export_key(format='PEM', pkcs=1)

        assert "BEGIN RSA PRIVATE KEY" in priv_key_pkcs1
        assert "BEGIN RSA PUBLIC KEY" in pub_key_pkcs1

        data = b"Hello, PKCS#1 test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs1)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs1)
        assert decrypted == data
        print(f"\nPKCS#1 format: encrypt/decrypt OK")

        sign = rsa_sign_pkcs1v15("Test message", priv_key_pkcs1)
        valid = rsa_verify_pkcs1v15("Test message", sign, pub_key_pkcs1)
        assert valid is True
        print(f"PKCS#1 format: sign/verify OK")

    def test_pkcs8_format(self):
        """Test with PKCS#8 format keys (BEGIN PRIVATE KEY)"""
        # Generate key in PKCS#8 format
        key = RSA.generate(2048)
        priv_key_pkcs8 = key.export_key(format='PEM', pkcs=8)
        pub_key_pkcs8 = key.publickey().export_key(format='PEM', pkcs=8)

        assert "BEGIN PRIVATE KEY" in priv_key_pkcs8
        assert "BEGIN PUBLIC KEY" in pub_key_pkcs8

        data = b"Hello, PKCS#8 test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs8)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs8)
        assert decrypted == data
        print(f"\nPKCS#8 format: encrypt/decrypt OK")

        sign = rsa_sign_pkcs1v15("Test message", priv_key_pkcs8)
        valid = rsa_verify_pkcs1v15("Test message", sign, pub_key_pkcs8)
        assert valid is True
        print(f"PKCS#8 format: sign/verify OK")

    def test_cross_format(self):
        """Test encryption with PKCS#8 public key, decryption with PKCS#1 private key"""
        key = RSA.generate(2048)
        priv_key_pkcs1 = key.export_key(format='PEM', pkcs=1)
        pub_key_pkcs8 = key.publickey().export_key(format='PEM', pkcs=8)

        data = b"Hello, cross-format test!"
        encrypted = rsa_encrypt_oaep(data, pub_key_pkcs8)
        decrypted = rsa_decrypt_oaep(encrypted, priv_key_pkcs1)
        assert decrypted == data
        print(f"\nCross-format: PKCS#8 pub + PKCS#1 priv OK")


class TestAES:
    def test_encrypt_gcm(self):
        key = b"12345678901234567890123456789012"
        nonce = os.urandom(12)
        plaintext = "Hello, AES-GCM encryption!"

        ciphertext = aes_encrypt_gcm(plaintext, key, nonce)
        assert ciphertext != ""
        print(f"\nEncrypted: {ciphertext[:50]}...")

        decrypted = aes_decrypt_gcm(ciphertext, key, nonce)
        assert decrypted.decode() == plaintext
        print(f"Decrypted: {decrypted.decode()}")
