/**
 * RSA 加密/解密示例 - Node.js
 * 使用内置 crypto 模块
 */

const crypto = require('crypto');

/**
 * 生成 RSA 密钥对
 * 默认生成 PKCS#8 格式（公钥: BEGIN PUBLIC KEY, 私钥: BEGIN PRIVATE KEY）
 * @returns {Object} { publicKey, privateKey }
 */
function rsaGenerateKeypair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
            type: 'spki',  // PKIX/SPKI 格式 (等同于 PKCS#8 公钥)
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',  // PKCS#8 格式
            format: 'pem'
        }
    });
}

/**
 * RSA-OAEP 加密
 * 自动支持 PKCS#1 (BEGIN RSA PUBLIC KEY) 和 PKCS#8 (BEGIN PUBLIC KEY) 格式的公钥
 * @param {string|Buffer} plaintext - 明文数据
 * @param {string} publicKey - PEM 格式公钥
 * @returns {Buffer} 密文
 */
function rsaEncrypt(plaintext, publicKey) {
    const encrypted = crypto.publicEncrypt(
        {
            key: publicKey,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        Buffer.from(plaintext)
    );
    return encrypted;
}

/**
 * RSA-OAEP 解密
 * 自动支持 PKCS#1 (BEGIN RSA PRIVATE KEY) 和 PKCS#8 (BEGIN PRIVATE KEY) 格式的私钥
 * @param {Buffer} ciphertext - 密文
 * @param {string} privateKey - PEM 格式私钥
 * @returns {Buffer} 明文
 */
function rsaDecrypt(ciphertext, privateKey) {
    const decrypted = crypto.privateDecrypt(
        {
            key: privateKey,
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: 'sha256'
        },
        ciphertext
    );
    return decrypted;
}

/**
 * RSA 签名
 * @param {string} data - 要签名的数据
 * @param {string} privateKey - PEM 格式私钥
 * @returns {Buffer} 签名
 */
function rsaSign(data, privateKey) {
    const sign = crypto.createSign('RSA-SHA256');
    sign.update(data);
    return sign.sign(privateKey);
}

/**
 * RSA 验签
 * @param {string} data - 原始数据
 * @param {Buffer} signature - 签名
 * @param {string} publicKey - PEM 格式公钥
 * @returns {boolean} 验签是否成功
 */
function rsaVerify(data, signature, publicKey) {
    const verify = crypto.createVerify('RSA-SHA256');
    verify.update(data);
    return verify.verify(publicKey, signature);
}

function main() {
    const { publicKey, privateKey } = rsaGenerateKeypair();
    console.log('RSA 密钥对生成成功');

    const plaintext = 'Hello, RSA encryption!';

    // 加密/解密
    const encrypted = rsaEncrypt(plaintext, publicKey);
    console.log(`RSA 加密结果 (hex): ${encrypted.toString('hex')}`);

    const decrypted = rsaDecrypt(encrypted, privateKey);
    console.log(`RSA 解密结果: ${decrypted.toString('utf8')}`);

    // 签名/验签
    const signature = rsaSign('Hello, RSA Sign!', privateKey);
    console.log(`RSA 签名 (hex): ${signature.toString('hex')}`);

    const valid = rsaVerify('Hello, RSA Sign!', signature, publicKey);
    console.log(`RSA 验签结果: ${valid}`);
}

main();
