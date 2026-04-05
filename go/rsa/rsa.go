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

// parsePrivateKey 解析 RSA 私钥，支持 PKCS#1 和 PKCS#8 两种格式
// PKCS#1: BEGIN RSA PRIVATE KEY
// PKCS#8: BEGIN PRIVATE KEY
func parsePrivateKey(privateKeyPEM string) (*rsa.PrivateKey, error) {
	pemBlock, _ := pem.Decode([]byte(privateKeyPEM))
	if pemBlock == nil {
		return nil, errors.New("无效的私钥")
	}

	var key *rsa.PrivateKey
	var err error

	switch pemBlock.Type {
	case "RSA PRIVATE KEY":
		// PKCS#1 格式
		key, err = x509.ParsePKCS1PrivateKey(pemBlock.Bytes)
	case "PRIVATE KEY":
		// PKCS#8 格式
		var rawKey interface{}
		rawKey, err = x509.ParsePKCS8PrivateKey(pemBlock.Bytes)
		if err == nil {
			key = rawKey.(*rsa.PrivateKey)
		}
	default:
		// 未知格式，尝试先按 PKCS#8 再按 PKCS#1 解析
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

// parsePublicKey 解析 RSA 公钥，支持 PKCS#1 和 PKIX/SPKI 两种格式
// PKCS#1: BEGIN RSA PUBLIC KEY
// PKIX/SPKI: BEGIN PUBLIC KEY
func parsePublicKey(publicKeyPEM string) (*rsa.PublicKey, error) {
	pemBlock, _ := pem.Decode([]byte(publicKeyPEM))
	if pemBlock == nil {
		return nil, errors.New("无效的公钥")
	}

	var key *rsa.PublicKey
	var err error

	switch pemBlock.Type {
	case "RSA PUBLIC KEY":
		// PKCS#1 格式
		key, err = x509.ParsePKCS1PublicKey(pemBlock.Bytes)
	case "PUBLIC KEY":
		// PKIX/SPKI 格式
		var pubKey interface{}
		pubKey, err = x509.ParsePKIXPublicKey(pemBlock.Bytes)
		if err == nil {
			key = pubKey.(*rsa.PublicKey)
		}
	default:
		// 未知格式，尝试先按 PKIX/SPKI 再按 PKCS#1 解析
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

// EncryptOAEP 使用 RSA-OAEP 算法加密数据
// 自动支持 PKCS#1 和 PKCS#8 格式的公钥
// 返回 Base64 编码的密文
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

// DecryptOAEP 使用 RSA-OAEP 算法解密数据
// 自动支持 PKCS#1 和 PKCS#8 格式的私钥
// 输入为 Base64 编码的密文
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

// SignPKCS1v15 使用 RSA-PKCS1v15 算法签名数据
// 自动支持 PKCS#1 和 PKCS#8 格式的私钥
// 返回 Base64 编码的签名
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

// VerifyPKCS1v15 使用 RSA-PKCS1v15 算法验签
// 自动支持 PKCS#1 和 PKCS#8 格式的公钥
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

// GenerateKeyPairPKCS1 生成 RSA 密钥对，PKCS#1 格式
// 私钥: BEGIN RSA PRIVATE KEY
// 公钥: BEGIN RSA PUBLIC KEY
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

// GenerateKeyPairPKCS8 生成 RSA 密钥对，PKCS#8 格式
// 私钥: BEGIN PRIVATE KEY
// 公钥: BEGIN PUBLIC KEY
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

// GenerateKeyPair 生成 RSA 密钥对，默认使用 PKCS#1 格式（兼容性更好）
func GenerateKeyPair(bits int) (publicKeyPEM string, privateKeyPEM string, err error) {
	return GenerateKeyPairPKCS1(bits)
}

// GetPublicKeyFromPrivateKey 从私钥中提取公钥
// pkcs8Format: true 返回 PKCS#8 格式 (BEGIN PUBLIC KEY)
//
//	false 返回 PKCS#1 格式 (BEGIN RSA PUBLIC KEY)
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

// ExportPublicKeyPKCS1 导出公钥为 PKCS#1 格式 (BEGIN RSA PUBLIC KEY)
func ExportPublicKeyPKCS1(pubKey *rsa.PublicKey) (string, error) {
	publicKeyBytes := x509.MarshalPKCS1PublicKey(pubKey)
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PUBLIC KEY",
		Bytes: publicKeyBytes,
	})), nil
}

// ExportPublicKeyPKCS8 导出公钥为 PKCS#8 (PKIX) 格式 (BEGIN PUBLIC KEY)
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

// ConvertPrivateKeyToPKCS8 将 PKCS#1 格式私钥转换为 PKCS#8 格式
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

// ConvertPrivateKeyToPKCS1 将 PKCS#8 格式私钥转换为 PKCS#1 格式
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

// ConvertPublicKeyToPKCS1 将 PKCS#8 格式公钥转换为 PKCS#1 格式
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

// ConvertPublicKeyToPKCS8 将 PKCS#1 格式公钥转换为 PKCS#8 格式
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

// GetPEMType 获取 PEM 密钥的类型
// 返回: "PKCS1", "PKCS8", 或 "UNKNOWN"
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
