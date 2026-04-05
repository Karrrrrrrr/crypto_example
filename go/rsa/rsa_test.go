package rsa

import (
	"testing"
)

func TestGenerateKeyPair(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatalf("Key generation error: %v", err)
	}
	if pubKey == "" || privKey == "" {
		t.Fatal("Keys should not be empty")
	}
	t.Log("RSA Key Pair generated successfully")
}

func TestEncryptOAEP(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatalf("Key generation error: %v", err)
	}

	data := []byte("Hello, RSA-OAEP encryption!")
	encrypted, err := EncryptOAEP(data, pubKey)
	if err != nil {
		t.Fatalf("RSA Encrypt error: %v", err)
	}
	if encrypted == "" {
		t.Fatal("Encrypted data should not be empty")
	}
	t.Logf("Encrypted: %s...", encrypted[:50])

	decrypted, err := DecryptOAEP(encrypted, privKey)
	if err != nil {
		t.Fatalf("RSA Decrypt error: %v", err)
	}
	if string(decrypted) != string(data) {
		t.Fatalf("Decrypted data mismatch: got %s, want %s", string(decrypted), string(data))
	}
	t.Logf("Decrypted: %s", string(decrypted))
}

func TestSignPKCS1v15(t *testing.T) {
	pubKey, privKey, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatalf("Key generation error: %v", err)
	}

	message := "Hello, RSA Sign!"
	sign, err := SignPKCS1v15(message, privKey)
	if err != nil {
		t.Fatalf("RSA Sign error: %v", err)
	}
	if sign == "" {
		t.Fatal("Signature should not be empty")
	}
	t.Logf("Signature: %s...", sign[:50])

	valid := VerifyPKCS1v15(message, sign, pubKey)
	if !valid {
		t.Fatal("Signature verification failed")
	}
	t.Log("Signature valid: true")
}
