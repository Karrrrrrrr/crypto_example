package rsa

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
)

// EncryptOAEP encrypts data using RSA-OAEP
func EncryptOAEP(data []byte, publicKeyPEM string) (string, error) {
	pemBlock, _ := pem.Decode([]byte(publicKeyPEM))
	if pemBlock == nil {
		return "", errors.New("invalid public key")
	}

	pkixPublicKey, err := x509.ParsePKIXPublicKey(pemBlock.Bytes)
	if err != nil {
		return "", err
	}

	encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pkixPublicKey.(*rsa.PublicKey), data, nil)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// DecryptOAEP decrypts data using RSA-OAEP
func DecryptOAEP(base64Data string, privateKeyPEM string) ([]byte, error) {
	pemBlock, _ := pem.Decode([]byte(privateKeyPEM))
	if pemBlock == nil {
		return nil, errors.New("invalid private key")
	}

	key, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	if err != nil {
		return nil, err
	}

	data, err := base64.StdEncoding.DecodeString(base64Data)
	if err != nil {
		return nil, err
	}

	return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, data, nil)
}

// SignPKCS1v15 signs data using RSA-PKCS1v15
func SignPKCS1v15(data string, privateKeyPEM string) (string, error) {
	pemBlock, _ := pem.Decode([]byte(privateKeyPEM))
	if pemBlock == nil {
		return "", errors.New("invalid private key")
	}

	key, err := x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	if err != nil {
		return "", err
	}

	hashed := sha256.Sum256([]byte(data))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hashed[:])
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(signature), nil
}

// VerifyPKCS1v15 verifies a signature
func VerifyPKCS1v15(data string, base64Sign string, publicKeyPEM string) bool {
	sign, err := base64.StdEncoding.DecodeString(base64Sign)
	if err != nil {
		return false
	}

	pemBlock, _ := pem.Decode([]byte(publicKeyPEM))
	if pemBlock == nil {
		return false
	}

	pkixPublicKey, err := x509.ParsePKIXPublicKey(pemBlock.Bytes)
	if err != nil {
		return false
	}

	hashed := sha256.Sum256([]byte(data))
	return rsa.VerifyPKCS1v15(pkixPublicKey.(*rsa.PublicKey), crypto.SHA256, hashed[:], sign) == nil
}

// GenerateKeyPair generates an RSA key pair
func GenerateKeyPair(bits int) (publicKeyPEM string, privateKeyPEM string, err error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", err
	}

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	}))

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", "", err
	}
	publicKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	}))

	return publicKeyPEM, privateKeyPEM, nil
}
