//! AES 加密/解密示例 - Rust
//! 使用 aes 和 rand crate

use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::Rng;

/// AES-256-CFB 加密器类型别名
type Aes256CfbEnc = KeyIvInit<aes::Aes256, aes::cipher::KeyIvStream>;
/// AES-256-CFB 解密器类型别名
type Aes256CfbDec = KeyIvInit<aes::Aes256, aes::cipher::KeyIvStream>;

/// AES-CFB 加密
/// key: 32 字节密钥
/// iv: 16 字节初始向量
/// 返回 Base64 编码的密文（包含 IV）
fn aes_encrypt(plaintext: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> String {
    let ciphertext = Aes256CfbEnc::new(key.into(), iv.into())
        .encrypt_blocks_mut(ciphertext_to_blocks(plaintext));

    // 将 IV 和密文合并存储/传输
    let mut combined = iv.to_vec();
    combined.extend_from_slice(&ciphertext);

    STANDARD.encode(&combined)
}

/// AES-CFB 解密
/// ciphertext: Base64 编码的密文（包含 IV）
/// key: 32 字节密钥
/// 返回解密后的明文
fn aes_decrypt(ciphertext_b64: &str, key: &[u8; 32]) -> String {
    let combined_decoded = STANDARD.decode(ciphertext_b64).unwrap();
    let iv_dec = &combined_decoded[..16];
    let ciphertext_dec = &combined_decoded[16..];

    let decrypted_blocks = Aes256CfbDec::new(key.into(), iv_dec.into())
        .decrypt_blocks_mut(ciphertext_to_blocks(ciphertext_dec));

    String::from_utf8(decrypted_blocks.concat()).unwrap()
}

/// 将数据转换为 AES 块
/// 添加 PKCS7 填充
fn ciphertext_to_blocks(data: &[u8]) -> Vec<aes::cipher::Block<aes::Aes256>> {
    let mut padded = data.to_vec();
    // PKCS7 填充
    let padding = 16 - (data.len() % 16);
    padded.extend(std::iter::repeat(padding as u8).take(padding));

    let mut blocks = Vec::new();
    for chunk in padded.chunks(16) {
        let mut block = aes::cipher::Block::<aes::Aes256>::from_slice(chunk);
        blocks.push(std::mem::take(&mut block));
    }
    blocks
}

pub fn main() {
    println!("=== AES 加密示例 (Rust) ===\n");

    // 生成随机密钥和 IV
    let key = rand::thread_rng().gen::<[u8; 32]>();  // 32 字节 AES-256 密钥
    let iv = rand::thread_rng().gen::<[u8; 16]>();   // 16 字节初始向量
    let plaintext = b"Hello, AES encryption!";

    // 加密
    println!("--- AES-CFB 加密/解密 ---");
    let ciphertext = aes_encrypt(plaintext, &key, &iv);
    println!("加密结果: {}", ciphertext);

    // 解密
    let decrypted = aes_decrypt(&ciphertext, &key);
    println!("解密结果: {}", decrypted);
}
