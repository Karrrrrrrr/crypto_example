use rsa::{
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding},
    Oaep, RsaPrivateKey, RsaPublicKey,
};
use sha2::Sha256;

pub fn main() {
    let mut rng = rand::thread_rng();

    // Generate key pair
    let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("failed to generate private key");
    let pub_key = RsaPublicKey::from(&priv_key);

    let plaintext = b"Hello, RSA encryption!";

    // Encrypt
    let enc_key = Oaep::new::<Sha256>();
    let ciphertext = pub_key
        .encrypt(&mut rng, enc_key, plaintext)
        .expect("encryption failed");

    println!("RSA Encrypted (hex): {}", hex::encode(&ciphertext));

    // Decrypt
    let dec_key = Oaep::new::<Sha256>();
    let decrypted = priv_key
        .decrypt(dec_key, &ciphertext)
        .expect("decryption failed");

    println!("RSA Decrypted: {}", String::from_utf8(decrypted).unwrap());
}
