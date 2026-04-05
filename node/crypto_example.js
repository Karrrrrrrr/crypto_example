/**
 * Crypto examples in Node.js
 * Supports: RSA-OAEP, RSA-PKCS1v15, AES-GCM
 */

const crypto = require('crypto');


// ============ RSA OAEP 加密/解密 ============

function rsaEncryptOAEP(data, publicKeyPEM) {
    const encrypted = crypto.publicEncrypt(
        {
            key: publicKeyPEM,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(data)
    );
    return encrypted.toString('base64');
}

function rsaDecryptOAEP(base64Data, privateKeyPEM) {
    const decrypted = crypto.privateDecrypt(
        {
            key: privateKeyPEM,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(base64Data, 'base64')
    );
    return decrypted;
}


// ============ RSA PKCS1v15 签名/验签 ============

function rsaSignPKCS1v15(data, privateKeyPEM) {
    const sign = crypto.sign('RSA-SHA256', Buffer.from(data), {
        key: privateKeyPEM,
        padding: crypto.constants.RSA_PKCS1_PADDING
    });
    return sign.toString('base64');
}

function rsaVerifyPKCS1v15(data, base64Sign, publicKeyPEM) {
    return crypto.verify('RSA-SHA256', Buffer.from(data), {
        key: publicKeyPEM,
        padding: crypto.constants.RSA_PKCS1_PADDING
    }, Buffer.from(base64Sign, 'base64'));
}


// ============ AES-GCM 加密/解密 ============

function aesEncryptGCM(plaintext, key, nonce) {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([encrypted, tag]).toString('base64');
}

function aesDecryptGCM(base64Ciphertext, key, nonce) {
    const ciphertext = Buffer.from(base64Ciphertext, 'base64');
    const tag = ciphertext.slice(-16);
    const encrypted = ciphertext.slice(0, -16);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(encrypted), decipher.final()]);
}


// ============ 密钥生成 ============

function generateRSAKeyPair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
    });
}


// ============ Demo ============

function main() {
    console.log('=== Crypto Examples in Node.js ===');
    console.log();

    // 1. 生成 RSA 密钥对
    console.log('--- RSA Key Pair Generation ---');
    const { publicKey, privateKey } = generateRSAKeyPair();
    console.log('RSA Key Pair generated successfully');

    // 2. RSA OAEP 加密/解密
    console.log();
    console.log('--- RSA-OAEP Encrypt/Decrypt ---');
    const data = Buffer.from('Hello, RSA-OAEP encryption!');
    const encrypted = rsaEncryptOAEP(data, publicKey);
    console.log(`Encrypted: ${encrypted.slice(0, 50)}...`);

    const decrypted = rsaDecryptOAEP(encrypted, privateKey);
    console.log(`Decrypted: ${decrypted.toString()}`);

    // 3. RSA PKCS1v15 签名/验签
    console.log();
    console.log('--- RSA-PKCS1v15 Sign/Verify ---');
    const sign = rsaSignPKCS1v15('Hello, RSA Sign!', privateKey);
    console.log(`Signature: ${sign.slice(0, 50)}...`);

    const valid = rsaVerifyPKCS1v15('Hello, RSA Sign!', sign, publicKey);
    console.log(`Signature valid: ${valid}`);

    // 4. AES-GCM 加密/解密
    console.log();
    console.log('--- AES-GCM Encrypt/Decrypt ---');
    const aesKey = Buffer.from('12345678901234567890123456789012'); // 32 bytes
    const nonce = crypto.randomBytes(12); // 12 bytes for GCM

    const plaintext = 'Hello, AES-GCM encryption!';
    const ciphertext = aesEncryptGCM(plaintext, aesKey, nonce);
    console.log(`Encrypted: ${ciphertext.slice(0, 50)}...`);

    const decryptedAES = aesDecryptGCM(ciphertext, aesKey, nonce);
    console.log(`Decrypted: ${decryptedAES.toString()}`);
}

main();
