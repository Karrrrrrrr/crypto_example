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
	"strings"
)

// parsePrivateKey parses RSA private key from PEM, supports both PKCS#1 and PKCS#8
func parsePrivateKey(privateKeyPEM string) (*rsa.PrivateKey, error) {
	pemBlock, _ := pem.Decode([]byte(privateKeyPEM))
	if pemBlock == nil {
		return nil, errors.New("invalid private key")
	}

	var key *rsa.PrivateKey
	var err error

	switch pemBlock.Type {
	case "RSA PRIVATE KEY":
		// PKCS#1 format
		key, err = x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	case "PRIVATE KEY":
		// PKCS#8 format
		var rawKey interface{}
		rawKey, err = x509.ParsePKCS8PrivateKey(pemBlock.Bytes)
		if err == nil {
			key = rawKey.(*rsa.PrivateKey)
		}
	default:
		// Unknown format, try PKCS#8 first then PKCS#1
		var rawKey interface{}
		rawKey, err = x509.ParsePKCS8PrivateKey(pemBlock.Bytes)
		if err != nil {
			key, err = x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
		} else {
			key = rawKey.(*rsa.PrivateKey)
		}
	}

	if err != nil {
		return nil, err
	}
	return key, nil
}

// parsePublicKey parses RSA public key from PEM, supports both PKCS#1 and PKIX/SPKI
func parsePublicKey(publicKeyPEM string) (*rsa.PublicKey, error) {
	pemBlock, _ := pem.Decode([]byte(publicKeyPEM))
	if pemBlock == nil {
		return nil, errors.New("invalid public key")
	}

	var key *rsa.PublicKey
	var err error

	switch pemBlock.Type {
	case "RSA PUBLIC KEY":
		// PKCS#1 format
		key, err = x509.ParsePKCS1PublicKey(pemBlock.Bytes)
	case "PUBLIC KEY":
		// PKIX/SPKI format
		var pubKey interface{}
		pubKey, err = x509.ParsePKIXPublicKey(pemBlock.Bytes)
		if err == nil {
			key = pubKey.(*rsa.PublicKey)
		}
	default:
		// Unknown format, try PKIX/SPKI first then PKCS#1
		var pubKey interface{}
		pubKey, err = x509.ParsePKIXPublicKey(pemBlock.Bytes)
		if err != nil {
			key, err = x509.ParsePKCS1PublicKey(pemBlock.Bytes)
		} else {
			key = pubKey.(*rsa.PublicKey)
		}
	}

	if err != nil {
		return nil, err
	}
	return key, nil
}

// EncryptOAEP encrypts data using RSA-OAEP
func EncryptOAEP(data []byte, publicKeyPEM string) (string, error) {
	pubKey, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", err
	}

	encrypted, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey, data, nil)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// DecryptOAEP decrypts data using RSA-OAEP
func DecryptOAEP(base64Data string, privateKeyPEM string) ([]byte, error) {
	privKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return nil, err
	}

	data, err := base64.StdEncoding.DecodeString(base64Data)
	if err != nil {
		return nil, err
	}

	return rsa.DecryptOAEP(sha256.New(), rand.Reader, privKey, data, nil)
}

// SignPKCS1v15 signs data using RSA-PKCS1v15
func SignPKCS1v15(data string, privateKeyPEM string) (string, error) {
	privKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	hashed := sha256.Sum256([]byte(data))
	signature, err := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, hashed[:])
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

	pubKey, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return false
	}

	hashed := sha256.Sum256([]byte(data))
	return rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hashed[:], sign) == nil
}

// GenerateKeyPairPKCS1 generates an RSA key pair in PKCS#1 format (RSA PRIVATE KEY / RSA PUBLIC KEY)
func GenerateKeyPairPKCS1(bits int) (publicKeyPEM string, privateKeyPEM string, err error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", err
	}

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(privateKey)
	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	}))

	publicKeyBytes := x509.MarshalPKCS1PublicKey(&privateKey.PublicKey)
	publicKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	}))

	return publicKeyPEM, privateKeyPEM, nil
}

// GenerateKeyPairPKCS8 generates an RSA key pair in PKCS#8 format (PRIVATE KEY / PUBLIC KEY)
func GenerateKeyPairPKCS8(bits int) (publicKeyPEM string, privateKeyPEM string, err error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return "", "", err
	}

	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		return "", "", err
	}
	privateKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyBytes,
	}))

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", "", err
	}
	publicKeyPEM = string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	}))

	return publicKeyPEM, privateKeyPEM, nil
}

// GenerateKeyPair generates an RSA key pair, defaults to PKCS#1 format for compatibility
func GenerateKeyPair(bits int) (publicKeyPEM string, privateKeyPEM string, err error) {
	return GenerateKeyPairPKCS1(bits)
}

// GetPublicKeyFromPrivateKey extracts public key PEM from private key PEM in specified format
func GetPublicKeyFromPrivateKey(privateKeyPEM string, pkcs8Format bool) (string, error) {
	privKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	if pkcs8Format {
		return ExportPublicKeyPKCS8(&privKey.PublicKey)
	}
	return ExportPublicKeyPKCS1(&privKey.PublicKey)
}

// ExportPublicKeyPKCS1 exports public key in PKCS#1 format (RSA PUBLIC KEY)
func ExportPublicKeyPKCS1(pubKey *rsa.PublicKey) (string, error) {
	publicKeyBytes := x509.MarshalPKCS1PublicKey(pubKey)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	})), nil
}

// ExportPublicKeyPKCS8 exports public key in PKCS#8 (PKIX) format (PUBLIC KEY)
func ExportPublicKeyPKCS8(pubKey *rsa.PublicKey) (string, error) {
	publicKeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	})), nil
}

// ConvertPrivateKeyToPKCS8 converts a PKCS#1 private key to PKCS#8 format
func ConvertPrivateKeyToPKCS8(privateKeyPEM string) (string, error) {
	privKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	privateKeyBytes, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return "", err
	}

	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privateKeyBytes,
	})), nil
}

// ConvertPrivateKeyToPKCS1 converts a PKCS#8 private key to PKCS#1 format
func ConvertPrivateKeyToPKCS1(privateKeyPEM string) (string, error) {
	privKey, err := parsePrivateKey(privateKeyPEM)
	if err != nil {
		return "", err
	}

	privateKeyBytes := x509.MarshalPKCS1PrivateKey(privKey)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privateKeyBytes,
	})), nil
}

// ConvertPublicKeyToPKCS1 converts a PKCS#8 public key to PKCS#1 format
func ConvertPublicKeyToPKCS1(publicKeyPEM string) (string, error) {
	pubKey, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", err
	}

	publicKeyBytes := x509.MarshalPKCS1PublicKey(pubKey)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	})), nil
}

// ConvertPublicKeyToPKCS8 converts a PKCS#1 public key to PKCS#8 format
func ConvertPublicKeyToPKCS8(publicKeyPEM string) (string, error) {
	pubKey, err := parsePublicKey(publicKeyPEM)
	if err != nil {
		return "", err
	}

	publicKeyBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return "", err
	}

	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: publicKeyBytes,
	})), nil
}

// GetPEMType returns the type of PEM key ("PKCS1", "PKCS8", or "UNKNOWN")
func GetPEMType(pemStr string) string {
	pemBlock, _ := pem.Decode([]byte(pemStr))
	if pemBlock == nil {
		return "UNKNOWN"
	}

	switch strings.ToUpper(pemBlock.Type) {
	case "RSA PRIVATE KEY":
		return "PKCS1"
	case "PRIVATE KEY":
		return "PKCS8"
	case "RSA PUBLIC KEY":
		return "PKCS1"
	case "PUBLIC KEY":
		return "PKCS8"
	default:
		return "UNKNOWN"
	}
}
