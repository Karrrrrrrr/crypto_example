"""
RSA encryption/decryption example in Python
Uses pycryptodome library
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def rsa_generate_keypair(bits: int = 2048):
    """Generate RSA key pair"""
    key = RSA.generate(bits)
    return key, key.publickey()


def rsa_encrypt(plaintext: bytes, pubkey) -> bytes:
    """Encrypt with RSA-OAEP"""
    cipher = PKCS1_OAEP.new(pubkey, hashAlgo=SHA256)
    return cipher.encrypt(plaintext)


def rsa_decrypt(ciphertext: bytes, privkey) -> bytes:
    """Decrypt with RSA-OAEP"""
    cipher = PKCS1_OAEP.new(privkey, hashAlgo=SHA256)
    return cipher.decrypt(ciphertext)


def main():
    plaintext = b"Hello, RSA encryption!"

    # Generate key pair
    privkey, pubkey = rsa_generate_keypair(2048)
    print("RSA Key pair generated")
    print(f'privateKey={privkey},  publicKey={pubkey}')

    encrypted = rsa_encrypt(plaintext, pubkey)
    print(f"RSA Encrypted (hex): {encrypted.hex()}")

    decrypted = rsa_decrypt(encrypted, privkey)
    print(f"RSA Decrypted: {decrypted.decode()}")


if __name__ == "__main__":
    main()
