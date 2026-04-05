package aes

import (
	"crypto/rand"
	"testing"
)

func TestEncryptGCM(t *testing.T) {
	key := []byte("12345678901234567890123456789012") // 32 bytes
	nonce := make([]byte, 12)
	rand.Read(nonce)

	plaintext := "Hello, AES-GCM encryption!"
	ciphertext, err := EncryptGCM(plaintext, key, nonce)
	if err != nil {
		t.Fatalf("AES-GCM Encrypt error: %v", err)
	}
	if ciphertext == "" {
		t.Fatal("Ciphertext should not be empty")
	}
	t.Logf("Encrypted: %s...", ciphertext[:50])

	decrypted, err := DecryptGCM(ciphertext, key, nonce)
	if err != nil {
		t.Fatalf("AES-GCM Decrypt error: %v", err)
	}
	if string(decrypted) != plaintext {
		t.Fatalf("Decrypted data mismatch: got %s, want %s", string(decrypted), plaintext)
	}
	t.Logf("Decrypted: %s", string(decrypted))
}

func TestEncryptCFB(t *testing.T) {
	key := []byte("12345678901234567890123456789012") // 32 bytes for AES-256
	plaintext := []byte("Hello, AES-CFB encryption!")

	encrypted, err := EncryptCFB(plaintext, key)
	if err != nil {
		t.Fatalf("AES-CFB Encrypt error: %v", err)
	}
	if encrypted == "" {
		t.Fatal("Encrypted data should not be empty")
	}
	t.Logf("Encrypted: %s", encrypted)

	decrypted, err := DecryptCFB(encrypted, key)
	if err != nil {
		t.Fatalf("AES-CFB Decrypt error: %v", err)
	}
	if string(decrypted) != string(plaintext) {
		t.Fatalf("Decrypted data mismatch: got %s, want %s", string(decrypted), string(plaintext))
	}
	t.Logf("Decrypted: %s", string(decrypted))
}
