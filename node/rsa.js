/**
 * RSA encryption/decryption example in Node.js
 * Uses built-in crypto module
 */

const crypto = require('crypto');

function rsaGenerateKeypair() {
    return crypto.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: {
            type: 'spki',
            format: 'pem'
        },
        privateKeyEncoding: {
            type: 'pkcs8',
            format: 'pem'
        }
    });
}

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

function main() {
    const { publicKey, privateKey } = rsaGenerateKeypair();
    console.log('RSA Key pair generated');

    const plaintext = 'Hello, RSA encryption!';

    const encrypted = rsaEncrypt(plaintext, publicKey);
    console.log(`RSA Encrypted (hex): ${encrypted.toString('hex')}`);

    const decrypted = rsaDecrypt(encrypted, privateKey);
    console.log(`RSA Decrypted: ${decrypted.toString('utf8')}`);
}

main();
