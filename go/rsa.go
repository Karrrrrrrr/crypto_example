package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"fmt"
)

// RSA encryption/decryption example

func rsaEncrypt(plaintext []byte, pubKey *rsa.PublicKey) ([]byte, error) {
	encryptedBytes, err := rsa.EncryptOAEP(
		sha256.New(),
		rand.Reader,
		pubKey,
		plaintext,
		nil,
	)
	return encryptedBytes, err
}

func rsaDecrypt(ciphertext []byte, privKey *rsa.PrivateKey) ([]byte, error) {
	decryptedBytes, err := rsa.DecryptOAEP(
		sha256.New(),
		rand.Reader,
		privKey,
		ciphertext,
		nil,
	)
	return decryptedBytes, err
}

func mainRSA() {
	// Generate key pair
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		fmt.Println("Key generation error:", err)
		return
	}
	pubKey := &privKey.PublicKey

	plaintext := []byte("Hello, RSA encryption!")

	encrypted, err := rsaEncrypt(plaintext, pubKey)
	if err != nil {
		fmt.Println("Encryption error:", err)
		return
	}
	fmt.Printf("RSA Encrypted (base64): %x\n", encrypted)

	decrypted, err := rsaDecrypt(encrypted, privKey)
	if err != nil {
		fmt.Println("Decryption error:", err)
		return
	}
	fmt.Printf("RSA Decrypted: %s\n", string(decrypted))
}
