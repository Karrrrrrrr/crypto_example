//! RSA 加密/解密示例 - Rust
//! 使用 rsa 和 sha2 crate

use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use sha2::Sha256;

/// 生成 RSA 密钥对
/// 返回 (私钥 PEM, 公钥 PEM)
fn generate_keypair() -> (String, String) {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("密钥生成失败");
    let pub_key = RsaPublicKey::from(&priv_key);

    // 导出为 PKCS#8 格式 (BEGIN PRIVATE KEY / BEGIN PUBLIC KEY)
    let priv_pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .expect("私钥导出失败")
        .to_string();
    let pub_pem = pub_key
        .to_public_key_pem(LineEnding::LF)
        .expect("公钥导出失败");

    (priv_pem, pub_pem)
}

/// RSA-OAEP 加密
/// pub_key: PEM 格式公钥，自动支持 PKCS#1 和 PKCS#8 格式
fn rsa_encrypt(plaintext: &[u8], pub_key_pem: &str) -> Vec<u8> {
    // 自动检测公钥格式
    let pub_key = RsaPublicKey::from_public_key_pem(pub_key_pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pub_key_pem))
        .expect("无效的公钥");

    let enc_key = Oaep::new::<Sha256>();
    pub_key
        .encrypt(&mut rand::thread_rng(), enc_key, plaintext)
        .expect("加密失败")
}

/// RSA-OAEP 解密
/// priv_key: PEM 格式私钥，自动支持 PKCS#1 和 PKCS#8 格式
fn rsa_decrypt(ciphertext: &[u8], priv_key_pem: &str) -> Vec<u8> {
    // 自动检测私钥格式
    let priv_key = RsaPrivateKey::from_pkcs8_pem(priv_key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(priv_key_pem))
        .expect("无效的私钥");

    let dec_key = Oaep::new::<Sha256>();
    priv_key
        .decrypt(dec_key, ciphertext)
        .expect("解密失败")
}

/// RSA 签名 (PKCS1v15)
fn rsa_sign(data: &[u8], priv_key_pem: &str) -> Vec<u8> {
    let priv_key = RsaPrivateKey::from_pkcs8_pem(priv_key_pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(priv_key_pem))
        .expect("无效的私钥");

    priv_key
        .sign(
            rsa::pkcs1v15::SigningKey::<Sha256>::new(priv_key),
            data,
        )
        .expect("签名失败")
}

/// RSA 验签 (PKCS1v15)
fn rsa_verify(data: &[u8], signature: &[u8], pub_key_pem: &str) -> bool {
    let pub_key = RsaPublicKey::from_public_key_pem(pub_key_pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pub_key_pem))
        .expect("无效的公钥");

    pub_key
        .verify(
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key),
            data,
            signature,
        )
        .is_ok()
}

pub fn main() {
    println!("=== RSA 加密示例 (Rust) ===\n");

    // 生成密钥对
    println!("--- RSA 密钥对生成 ---");
    let (priv_key, pub_key) = generate_keypair();
    println!("RSA 密钥对生成成功\n");

    let plaintext = b"Hello, RSA encryption!";

    // 加密/解密
    println!("--- RSA-OAEP 加密/解密 ---");
    let ciphertext = rsa_encrypt(plaintext, &pub_key);
    println!("加密结果 (hex): {}", hex::encode(&ciphertext));

    let decrypted = rsa_decrypt(&ciphertext, &priv_key);
    println!("解密结果: {}\n", String::from_utf8(decrypted).unwrap());

    // 签名/验签
    println!("--- RSA-PKCS1v15 签名/验签 ---");
    let message = "Hello, RSA Sign!";
    let signature = rsa_sign(message.as_bytes(), &priv_key);
    println!("签名 (hex): {}", hex::encode(&signature));

    let valid = rsa_verify(message.as_bytes(), &signature, &pub_key);
    println!("验签结果: {}\n", valid);
}
