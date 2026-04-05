# 加密示例项目 (Crypto Examples)

多语言实现的加密工具集，支持 RSA-OAEP、RSA-PKCS1v15、AES-GCM 等主流加密算法。

## 项目结构

```
crypto_example/
├── go/                 # Go 语言实现
│   ├── rsa/
│   │   ├── rsa.go
│   │   └── rsa_test.go
│   ├── aes/
│   │   ├── aes.go
│   │   └── aes_test.go
│   └── go.mod
├── python/             # Python 语言实现
│   ├── crypto_example.py
│   └── test_crypto.py
├── node/               # Node.js 实现
│   ├── rsa.js
│   └── aes.js
├── rust/               # Rust 语言实现
│   ├── src/
│   │   ├── rsa_example.rs
│   │   └── aes_example.rs
│   └── Cargo.toml
├── java/               # Java 语言实现 (Maven)
│   ├── pom.xml
│   └── src/
│       ├── main/java/com/crypto/
│       └── test/java/com/crypto/
└── Makefile            # 密钥生成脚本
```

## 支持的算法

| 算法 | 用途 | 说明 |
|------|------|------|
| **RSA-OAEP** | 加密/解密 | 推荐使用，安全性更高 |
| **RSA-PKCS1v15** | 签名/验签 | 兼容性更好 |
| **AES-GCM** | 对称加密 | 带认证加密，推荐使用 |
| **AES-CFB** | 对称加密 | 传统模式 |

## 密钥格式

支持两种 PEM 格式，函数自动识别：

| 格式 | 私钥 | 公钥 |
|------|------|------|
| **PKCS#1** | `-----BEGIN RSA PRIVATE KEY-----` | `-----BEGIN RSA PUBLIC KEY-----` |
| **PKCS#8** | `-----BEGIN PRIVATE KEY-----` | `-----BEGIN PUBLIC KEY-----` |

---

## 快速开始

### Go

```bash
cd go
go test ./... -v
```

**主要函数**：

```go
import "crypto_example/rsa"
import "crypto_example/aes"

// 密钥生成
pubKey, privKey, _ := rsa.GenerateKeyPair(2048)           // 默认 PKCS#1
pubKey, privKey, _ := rsa.GenerateKeyPairPKCS1(2048)      // PKCS#1
pubKey, privKey, _ := rsa.GenerateKeyPairPKCS8(2048)      // PKCS#8

// RSA 加解密（自动识别密钥格式）
encrypted, _ := rsa.EncryptOAEP(data, pubKey)
decrypted, _ := rsa.DecryptOAEP(base64Data, privKey)

// RSA 签名验签
signature, _ := rsa.SignPKCS1v15(data, privKey)
valid := rsa.VerifyPKCS1v15(data, signature, pubKey)

// 格式转换
pkcs8Key, _ := rsa.ConvertPrivateKeyToPKCS8(privKey)
pkcs1Key, _ := rsa.ConvertPrivateKeyToPKCS1(privKey)
pemType := rsa.GetPEMType(pem)  // 返回 "PKCS1" 或 "PKCS8"

// AES 加解密
aesKey := make([]byte, 32)
aesIv := make([]byte, 16)
rand.Read(aesKey)
rand.Read(aesIv)

ciphertext, _ := aes.EncryptGCM(plaintext, aesKey, nonce)
decrypted, _ := aes.DecryptGCM(ciphertext, aesKey, nonce)
```

---

### Python

```bash
cd python
pip install pycryptodome
pytest test_crypto.py -v
```

**主要函数**：

```python
from crypto_example import (
    generate_rsa_keypair,
    rsa_encrypt_oaep,
    rsa_decrypt_oaep,
    rsa_sign_pkcs1v15,
    rsa_verify_pkcs1v15,
    aes_encrypt_gcm,
    aes_decrypt_gcm,
)

# 密钥生成（PKCS#8 格式）
pub_key, priv_key = generate_rsa_keypair(2048)

# RSA 加解密
encrypted = rsa_encrypt_oaep(data, pub_key)
decrypted = rsa_decrypt_oaep(encrypted, priv_key)

# RSA 签名验签
signature = rsa_sign_pkcs1v15(message, priv_key)
valid = rsa_verify_pkcs1v15(message, signature, pub_key)

# AES 加解密
import os
nonce = os.urandom(12)
ciphertext = aes_encrypt_gcm(plaintext, aes_key, nonce)
decrypted = aes_decrypt_gcm(ciphertext, aes_key, nonce)
```

> Python 的 `RSA.import_key()` 自动支持两种 PEM 格式

---

### Node.js

```bash
cd node
node rsa.js
node aes.js
```

**主要函数**：

```javascript
const crypto = require('crypto');

// 密钥生成（PKCS#8 格式）
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

// RSA OAEP 加密
const encrypted = crypto.publicEncrypt({
    key: publicKey,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha256'
}, Buffer.from(plaintext));

// RSA 解密
const decrypted = crypto.privateDecrypt({
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
    oaepHash: 'sha256'
}, encrypted);

// RSA 签名
const sign = crypto.createSign('RSA-SHA256');
sign.update(data);
const signature = sign.sign(privateKey);

// RSA 验签
const verify = crypto.createVerify('RSA-SHA256');
verify.update(data);
const valid = verify.verify(publicKey, signature);
```

---

### Rust

```bash
cd rust
cargo run --example rsa_example
cargo run --example aes_example
```

**主要函数**：

```rust
use rsa::{pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey}, Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;

// 密钥生成
let mut rng = rand::thread_rng();
let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate key");
let pub_key = RsaPublicKey::from(&priv_key);

// RSA OAEP 加密（自动识别格式）
let pub_key = RsaPublicKey::from_public_key_pem(pub_pem)
    .or_else(|_| RsaPublicKey::from_pkcs1_pem(pub_pem))?;
let ciphertext = pub_key.encrypt(&mut rng, Oaep::new::<Sha256>(), data)?;

// RSA OAEP 解密
let priv_key = RsaPrivateKey::from_pkcs8_pem(priv_pem)
    .or_else(|_| RsaPrivateKey::from_pkcs1_pem(priv_pem))?;
let decrypted = priv_key.decrypt(Oaep::new::<Sha256>(), &ciphertext)?;
```

---

### Java (Maven)

```bash
cd java
mvn compile
mvn exec:java -Dexec.mainClass="com.crypto.App"
mvn test
```

**主要函数**：

```java
import com.crypto.rsa.RsaUtils;
import com.crypto.aes.AesUtils;

// 密钥生成（默认 PKCS#1 格式）
KeyPair keyPair = RsaUtils.generateKeyPair(2048);
KeyPair keyPairPKCS8 = RsaUtils.generateKeyPairPKCS8(2048);

// RSA OAEP 加解密
String encrypted = RsaUtils.encryptOAEP(data.getBytes(), publicKeyPem);
byte[] decrypted = RsaUtils.decryptOAEP(base64Data, privateKeyPem);

// RSA 签名验签
String signature = RsaUtils.signPKCS1v15(message, privateKeyPem);
boolean valid = RsaUtils.verifyPKCS1v15(message, signature, publicKeyPem);

// 格式转换
String pkcs8Key = RsaUtils.toPemPKCS8(privateKey);
String pkcs1Key = RsaUtils.toPemPKCS1(privateKey);
String pemType = RsaUtils.getPemType(pem);

// AES GCM 加解密
byte[] key = AesUtils.generateKey();
byte[] nonce = AesUtils.generateNonce();
String ciphertext = AesUtils.encryptGCM(plaintext, key, nonce);
String decrypted = AesUtils.decryptGCM(ciphertext, key, nonce);
```

---

## 安全通信流程

典型的加密通信流程（参考 Safeheron API）：

```
【发送请求】

1. 生成随机 AES 密钥和 IV
   aesKey = random(32 bytes)
   aesIv = random(16 bytes)

2. 用 AES-GCM 加密业务数据
   bizContent = encrypt_GCM(data, aesKey, aesIv)

3. 用 RSA-OAEP 加密 AES 密钥
   key = encrypt_OAEP(aesKey + aesIv, dealerPublicKey)

4. 用 RSA 签名参数
   sig = sign_RSA(serialize(apiKey, timestamp, bizContent, key), clientPrivateKey)

5. 发送: apiKey, timestamp, bizContent, key, sig

---

【接收响应】

1. 验签
   verify_RSA(serialize(key, timestamp, bizContent), sig, dealerPublicKey)

2. 解密 AES 密钥
   aesKey + aesIv = decrypt_OAEP(key, clientPrivateKey)

3. 解密业务数据
   data = decrypt_GCM(bizContent, aesKey, aesIv)
```

---

## 生成测试密钥

```bash
# 使用 OpenSSL 生成 PKCS#1 格式密钥
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out public.pem

# 转换为 PKCS#8 格式
openssl pkcs8 -topk8 -nocrypt -in private.pem -out private_pkcs8.pem

# 或使用项目中的 Makefile
make gen-key-v2
```

---

## 许可证

MIT License
