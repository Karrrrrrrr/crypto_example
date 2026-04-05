/**
 * AES 加密/解密示例 - Node.js
 * 使用内置 crypto 模块
 */

const crypto = require('crypto');

const ALGORITHM = 'aes-256-cfb';  // AES-256 CFB 模式
const IV_LENGTH = 16;  // 初始向量长度

/**
 * AES-CFB 加密
 * @param {string} plaintext - 明文
 * @param {Buffer} key - 32 字节密钥
 * @returns {string} Base64 编码的密文（包含随机 IV）
 */
function aesEncrypt(plaintext, key) {
    // 生成随机初始向量
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ALGORITHM, Buffer.from(key), iv);

    let encrypted = cipher.update(plaintext, 'utf8', 'base64');
    encrypted += cipher.final('base64');

    // 返回 IV + 密文（均为 Base64 编码）
    const combined = Buffer.concat([iv, Buffer.from(encrypted, 'base64')]);
    return combined.toString('base64');
}

/**
 * AES-CFB 解密
 * @param {string} ciphertextStr - Base64 编码的密文（包含 IV）
 * @param {Buffer} key - 32 字节密钥
 * @returns {string} 明文
 */
function aesDecrypt(ciphertextStr, key) {
    const combined = Buffer.from(ciphertextStr, 'base64');
    const iv = combined.slice(0, IV_LENGTH);
    const encrypted = combined.slice(IV_LENGTH);

    const decipher = crypto.createDecipheriv(ALGORITHM, Buffer.from(key), iv);

    let decrypted = decipher.update(encrypted);
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    return decrypted.toString('utf8');
}

/**
 * AES-GCM 加密（带认证加密）
 * @param {string} plaintext - 明文
 * @param {Buffer} key - 32 字节密钥
 * @returns {Object} { ciphertext, nonce, tag }
 */
function aesEncryptGCM(plaintext, key) {
    const nonce = crypto.randomBytes(12);  // 12 字节随机数
    const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(key), nonce);

    let encrypted = cipher.update(plaintext, 'utf8');
    encrypted = Buffer.concat([encrypted, cipher.final()]);
    const tag = cipher.getAuthTag();

    return {
        ciphertext: encrypted.toString('base64'),
        nonce: nonce.toString('base64'),
        tag: tag.toString('base64')
    };
}

/**
 * AES-GCM 解密（带认证加密）
 * @param {string} ciphertext - Base64 编码的密文
 * @param {Buffer} key - 32 字节密钥
 * @param {Buffer} nonce - 12 字节随机数
 * @param {Buffer} tag - 认证标签
 * @returns {string} 明文
 */
function aesDecryptGCM(ciphertext, key, nonce, tag) {
    const decipher = crypto.createDecipheriv('aes-256-gcm', Buffer.from(key), Buffer.from(nonce, 'base64'));
    decipher.setAuthTag(Buffer.from(tag, 'base64'));

    let decrypted = decipher.update(Buffer.from(ciphertext, 'base64'));
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    return decrypted.toString('utf8');
}

function main() {
    const key = crypto.randomBytes(32);  // 32 字节 AES-256 密钥
    const plaintext = 'Hello, AES encryption!';

    // CFB 模式加密
    const encrypted = aesEncrypt(plaintext, key);
    console.log(`AES-CFB 加密结果: ${encrypted}`);

    const decrypted = aesDecrypt(encrypted, key);
    console.log(`AES-CFB 解密结果: ${decrypted}`);

    // GCM 模式加密
    console.log();
    const { ciphertext, nonce, tag } = aesEncryptGCM(plaintext, key);
    console.log(`AES-GCM 密文: ${ciphertext}`);
    console.log(`AES-GCM Nonce: ${nonce}`);

    const decryptedGCM = aesDecryptGCM(ciphertext, key, nonce, tag);
    console.log(`AES-GCM 解密结果: ${decryptedGCM}`);
}

main();
