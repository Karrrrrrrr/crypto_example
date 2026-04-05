/**
 * AES encryption/decryption example in Node.js
 * Uses built-in crypto module
 */

const crypto = require('crypto');

const ALGORITHM = 'aes-256-cfb';
const IV_LENGTH = 16;

function aesEncrypt(plaintext, key) {
    const iv = crypto.randomBytes(IV_LENGTH);
    const cipher = crypto.createCipheriv(ALGORITHM, Buffer.from(key), iv);

    let encrypted = cipher.update(plaintext, 'utf8', 'base64');
    encrypted += cipher.final('base64');

    // Return IV + ciphertext as base64
    const combined = Buffer.concat([iv, Buffer.from(encrypted, 'base64')]);
    return combined.toString('base64');
}

function aesDecrypt(ciphertextStr, key) {
    const combined = Buffer.from(ciphertextStr, 'base64');
    const iv = combined.slice(0, IV_LENGTH);
    const encrypted = combined.slice(IV_LENGTH);

    const decipher = crypto.createDecipheriv(ALGORITHM, Buffer.from(key), iv);

    let decrypted = decipher.update(encrypted);
    decrypted = Buffer.concat([decrypted, decipher.final()]);

    return decrypted.toString('utf8');
}

function main() {
    const key = crypto.randomBytes(32); // 32 bytes for AES-256
    const plaintext = 'Hello, AES encryption!';

    const encrypted = aesEncrypt(plaintext, key);
    console.log(`AES Encrypted: ${encrypted}`);

    const decrypted = aesDecrypt(encrypted, key);
    console.log(`AES Decrypted: ${decrypted}`);
}

main();
