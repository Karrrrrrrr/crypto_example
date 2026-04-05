mod aes_example;
mod rsa_example;

fn main() {
    println!("=== Crypto Examples in Rust ===\n");

    println!("--- AES-256-CFB ---");
    aes_example::main();

    println!("\n--- RSA-OAEP ---");
    rsa_example::main();
}
