use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD, Engine};
use rand::Rng;

type Aes256CfbEnc = KeyIvInit<aes::Aes256, aes::cipher::KeyIvStream>;
type Aes256CfbDec = KeyIvInit<aes::Aes256, aes::cipher::KeyIvStream>;

pub fn main() {
    let key = rand::thread_rng().gen::<[u8; 32]>();
    let iv = rand::thread_rng().gen::<[u8; 16]>();
    let plaintext = b"Hello, AES encryption!";

    // Encrypt
    let ciphertext = Aes256CfbEnc::new(&key.into(), &iv.into())
        .encrypt_blocks_mut(ciphertext_to_blocks(plaintext));

    // Combine IV and ciphertext for storage/transmission
    let mut combined = iv.to_vec();
    combined.extend_from_slice(&ciphertext);

    let encrypted_b64 = STANDARD.encode(&combined);
    println!("AES Encrypted: {}", encrypted_b64);

    // Decrypt
    let combined_decoded = STANDARD.decode(&encrypted_b64).unwrap();
    let iv_dec = &combined_decoded[..16];
    let ciphertext_dec = &combined_decoded[16..];

    let decrypted_blocks = Aes256CfbDec::new(&key.into(), iv_dec.into())
        .decrypt_blocks_mut(ciphertext_to_blocks(ciphertext_dec));

    let decrypted = String::from_utf8(decrypted_blocks.concat()).unwrap();
    println!("AES Decrypted: {}", decrypted);
}

fn ciphertext_to_blocks(data: &[u8]) -> Vec<aes::cipher::Block<aes::Aes256>> {
    let mut padded = data.to_vec();
    // PKCS7 padding
    let padding = 16 - (data.len() % 16);
    padded.extend(std::iter::repeat(padding as u8).take(padding));

    let mut blocks = Vec::new();
    for chunk in padded.chunks(16) {
        let mut block = aes::cipher::Block::<aes::Aes256>::from_slice(chunk);
        blocks.push(std::mem::take(&mut block));
    }
    blocks
}
