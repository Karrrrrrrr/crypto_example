use aes::Aes256;
use aes_gcm::{
    aead::{Aead, KeyInit},
    AesGcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{
    pkcs1::v1_5::{SigningAlgorithm, VerificationAlgorithm},
    sha2::Sha256,
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use std::str;

// ============ RSA OAEP 加密/解密 ============

fn rsa_encrypt_oaep(data: &[u8], public_key_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    let public_key = RsaPublicKey::from_public_key_pem(public_key_pem)?;
    let enc_key = Oaep::new::<Sha256>();
    let ciphertext = public_key.encrypt(&mut rand::thread_rng(), enc_key, data)?;
    Ok(BASE64.encode(&ciphertext))
}

fn rsa_decrypt_oaep(base64_data: &str, private_key_pem: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let private_key = RsaPrivateKey::from_private_key_pem(private_key_pem)?;
    let data = BASE64.decode(base64_data)?;
    let dec_key = Oaep::new::<Sha256>();
    let plaintext = private_key.decrypt(dec_key, &data)?;
    Ok(plaintext)
}

// ============ RSA PKCS1v15 签名/验签 ============

fn rsa_sign_pkcs1v15(data: &str, private_key_pem: &str) -> Result<String, Box<dyn std::error::Error>> {
    let private_key = RsaPrivateKey::from_private_key_pem(private_key_pem)?;
    let hashed = Sha256::digest(data.as_bytes());
    let signature = private_key.sign(SigningAlgorithm::PKCS1v15Sign { hash: rsa::pkcs1::v1_5::Hash::SHA2_256 }, hashed.as_slice())?;
    Ok(BASE64.encode(&signature))
}

fn rsa_verify_pkcs1v15(data: &str, base64_sign: &str, public_key_pem: &str) -> Result<bool, Box<dyn std::error::Error>> {
    let public_key = RsaPublicKey::from_public_key_pem(public_key_pem)?;
    let sign = BASE64.decode(base64_sign)?;
    let hashed = Sha256::digest(data.as_bytes());
    let result = public_key.verify(
        VerificationAlgorithm::PKCS1v15Sign { hash: rsa::pkcs1::v1_5::Hash::SHA2_256 },
        hashed.as_slice(),
        &sign,
    );
    Ok(result.is_ok())
}

// ============ AES-GCM 加密/解密 ============

fn aes_encrypt_gcm(plaintext: &str, key: &[u8], nonce: &[u8]) -> Result<String, Box<dyn std::error::Error>> {
    let cipher = AesGcm::<Aes256>::new_from_slice(key)?;
    let nonce = Nonce::from_slice(nonce);
    let ciphertext = cipher.encrypt(nonce, plaintext.as_bytes())?;
    Ok(BASE64.encode(&ciphertext))
}

fn aes_decrypt_gcm(base64_ciphertext: &str, key: &[u8], nonce: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let ciphertext = BASE64.decode(base64_ciphertext)?;
    let cipher = AesGcm::<Aes256>::new_from_slice(key)?;
    let nonce = Nonce::from_slice(nonce);
    let plaintext = cipher.decrypt(nonce, ciphertext.as_ref())?;
    Ok(plaintext)
}

// ============ 密钥生成 ============

fn generate_rsa_keypair() -> Result<(String, String), Box<dyn std::error::Error>> {
    let mut rng = rand::thread_rng();
    let private_key = RsaPrivateKey::new(&mut rng, 2048)?;
    let public_key = RsaPublicKey::from(&private_key);

    let private_key_pem = private_key.to_private_key_pem(pkcs8::LineEnding::LF)?;
    let public_key_pem = public_key.to_public_key_pem(pkcs8::LineEnding::LF)?;

    Ok((public_key_pem, private_key_pem))
}

// ============ Demo ============

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== Crypto Examples in Rust ===");
    println!();

    // 1. 生成 RSA 密钥对
    println!("--- RSA Key Pair Generation ---");
    let (public_key_pem, private_key_pem) = generate_rsa_keypair()?;
    println!("RSA Key Pair generated successfully");

    // 2. RSA OAEP 加密/解密
    println!();
    println!("--- RSA-OAEP Encrypt/Decrypt ---");
    let data = b"Hello, RSA-OAEP encryption!";
    let encrypted = rsa_encrypt_oaep(data, &public_key_pem)?;
    println!("Encrypted: {}...", &encrypted[..50.min(encrypted.len())]);

    let decrypted = rsa_decrypt_oaep(&encrypted, &private_key_pem)?;
    println!("Decrypted: {}", str::from_utf8(&decrypted)?);

    // 3. RSA PKCS1v15 签名/验签
    println!();
    println!("--- RSA-PKCS1v15 Sign/Verify ---");
    let sign = rsa_sign_pkcs1v15("Hello, RSA Sign!", &private_key_pem)?;
    println!("Signature: {}...", &sign[..50.min(sign.len())]);

    let valid = rsa_verify_pkcs1v15("Hello, RSA Sign!", &sign, &public_key_pem)?;
    println!("Signature valid: {}", valid);

    // 4. AES-GCM 加密/解密
    println!();
    println!("--- AES-GCM Encrypt/Decrypt ---");
    let aes_key = b"12345678901234567890123456789012"; // 32 bytes
    let nonce = rand::random::<[u8; 12]>(); // 12 bytes for GCM

    let plaintext = "Hello, AES-GCM encryption!";
    let ciphertext = aes_encrypt_gcm(plaintext, aes_key, &nonce)?;
    println!("Encrypted: {}...", &ciphertext[..50.min(ciphertext.len())]);

    let decrypted_aes = aes_decrypt_gcm(&ciphertext, aes_key, &nonce)?;
    println!("Decrypted: {}", str::from_utf8(&decrypted_aes)?);

    Ok(())
}
