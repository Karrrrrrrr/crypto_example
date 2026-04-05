package rsa

import (
	"strings"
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

func TestPKCS1Format(t *testing.T) {
	// Generate PKCS#1 format keys
	pubKey, privKey, err := GenerateKeyPairPKCS1(2048)
	if err != nil {
		t.Fatalf("Key generation error: %v", err)
	}

	t.Log(pubKey)
	t.Log(privKey)

	if !strings.Contains(pubKey, "RSA PUBLIC KEY") {
		t.Fatal("Expected RSA PUBLIC KEY type")
	}
	if !strings.Contains(privKey, "RSA PRIVATE KEY") {
		t.Fatal("Expected RSA PRIVATE KEY type")
	}

	data := []byte("Hello, PKCS#1 test!")
	encrypted, err := EncryptOAEP(data, pubKey)
	if err != nil {
		t.Fatalf("PKCS#1 Encrypt error: %v", err)
	}

	decrypted, err := DecryptOAEP(encrypted, privKey)
	if err != nil {
		t.Fatalf("PKCS#1 Decrypt error: %v", err)
	}
	if string(decrypted) != string(data) {
		t.Fatal("PKCS#1 decrypt mismatch")
	}
	t.Log("PKCS#1 format: encrypt/decrypt OK")

	sign, err := SignPKCS1v15("Test message", privKey)
	if err != nil {
		t.Fatalf("PKCS#1 Sign error: %v", err)
	}
	valid := VerifyPKCS1v15("Test message", sign, pubKey)
	if !valid {
		t.Fatal("PKCS#1 verify failed")
	}
	t.Log("PKCS#1 format: sign/verify OK")
}

func TestPKCS8Format(t *testing.T) {
	// Generate PKCS#8 format keys
	pubKey, privKey, err := GenerateKeyPairPKCS8(2048)
	if err != nil {
		t.Fatalf("Key generation error: %v", err)
	}
	t.Log(pubKey)
	t.Log(privKey)

	if !strings.Contains(pubKey, "PUBLIC KEY") || strings.Contains(pubKey, "RSA PUBLIC KEY") {
		t.Fatal("Expected PUBLIC KEY (not RSA PUBLIC KEY)")
	}
	if !strings.Contains(privKey, "PRIVATE KEY") || strings.Contains(privKey, "RSA PRIVATE KEY") {
		t.Fatal("Expected PRIVATE KEY (not RSA PRIVATE KEY)")
	}

	data := []byte("Hello, PKCS#8 test!")
	encrypted, err := EncryptOAEP(data, pubKey)
	if err != nil {
		t.Fatalf("PKCS#8 Encrypt error: %v", err)
	}

	decrypted, err := DecryptOAEP(encrypted, privKey)
	if err != nil {
		t.Fatalf("PKCS#8 Decrypt error: %v", err)
	}
	if string(decrypted) != string(data) {
		t.Fatal("PKCS#8 decrypt mismatch")
	}
	t.Log("PKCS#8 format: encrypt/decrypt OK")

	sign, err := SignPKCS1v15("Test message", privKey)
	if err != nil {
		t.Fatalf("PKCS#8 Sign error: %v", err)
	}
	valid := VerifyPKCS1v15("Test message", sign, pubKey)
	if !valid {
		t.Fatal("PKCS#8 verify failed")
	}
	t.Log("PKCS#8 format: sign/verify OK")
}

func TestCrossFormat(t *testing.T) {
	// Generate one key pair, export private as PKCS#1 and public as PKCS#8
	_, privKeyPKCS1, _ := GenerateKeyPairPKCS1(2048)
	pubKeyPKCS8, _ := GetPublicKeyFromPrivateKey(privKeyPKCS1, true)

	data := []byte("Hello, cross-format test!")
	encrypted, err := EncryptOAEP(data, pubKeyPKCS8)
	if err != nil {
		t.Fatalf("Cross-format Encrypt error: %v", err)
	}

	decrypted, err := DecryptOAEP(encrypted, privKeyPKCS1)
	if err != nil {
		t.Fatalf("Cross-format Decrypt error: %v", err)
	}
	if string(decrypted) != string(data) {
		t.Fatal("Cross-format decrypt mismatch")
	}
	t.Log("Cross-format: PKCS#8 pub + PKCS#1 priv OK")
}

func TestConvertPrivateKeyFormats(t *testing.T) {
	// Convert PKCS#1 to PKCS#8
	_, privKeyPKCS1, _ := GenerateKeyPairPKCS1(2048)
	pkcs8Key, err := ConvertPrivateKeyToPKCS8(privKeyPKCS1)
	if err != nil {
		t.Fatalf("Convert to PKCS#8 error: %v", err)
	}
	if !strings.Contains(pkcs8Key, "PRIVATE KEY") {
		t.Fatal("Converted key should be PKCS#8 format")
	}

	// Convert PKCS#8 to PKCS#1
	pkcs1Key, err := ConvertPrivateKeyToPKCS1(pkcs8Key)
	if err != nil {
		t.Fatalf("Convert to PKCS#1 error: %v", err)
	}
	if !strings.Contains(pkcs1Key, "RSA PRIVATE KEY") {
		t.Fatal("Converted key should be PKCS#1 format")
	}
	t.Log("Private key format conversion OK")
}

func TestConvertPublicKeyFormats(t *testing.T) {
	// Convert PKCS#1 to PKCS#8
	pubKeyPKCS1, _, _ := GenerateKeyPairPKCS1(2048)
	pkcs8Key, err := ConvertPublicKeyToPKCS8(pubKeyPKCS1)
	if err != nil {
		t.Fatalf("Convert to PKCS#8 error: %v", err)
	}
	if !strings.Contains(pkcs8Key, "PUBLIC KEY") {
		t.Fatal("Converted key should be PKCS#8 format")
	}

	// Convert PKCS#8 to PKCS#1
	pkcs1Key, err := ConvertPublicKeyToPKCS1(pkcs8Key)
	if err != nil {
		t.Fatalf("Convert to PKCS#1 error: %v", err)
	}
	if !strings.Contains(pkcs1Key, "RSA PUBLIC KEY") {
		t.Fatal("Converted key should be PKCS#1 format")
	}
	t.Log("Public key format conversion OK")
}

func TestGetPEMType(t *testing.T) {
	_, privKey, _ := GenerateKeyPairPKCS1(2048)
	pubKey, _, _ := GenerateKeyPairPKCS8(2048)

	if GetPEMType(privKey) != "PKCS1" {
		t.Fatal("Expected PKCS1 for RSA PRIVATE KEY")
	}
	if GetPEMType(pubKey) != "PKCS8" {
		t.Fatal("Expected PKCS8 for PUBLIC KEY")
	}
	if GetPEMType("invalid") != "UNKNOWN" {
		t.Fatal("Expected UNKNOWN for invalid PEM")
	}
	t.Log("GetPEMType OK")
}
