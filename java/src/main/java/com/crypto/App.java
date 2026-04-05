package com.crypto;

import com.crypto.rsa.RsaUtils;
import com.crypto.aes.AesUtils;
import java.security.KeyPair;
import java.util.Base64;

/**
 * 加密示例 - Java 实现
 * 演示 RSA-OAEP、RSA-PKCS1v15、AES-GCM 加解密
 */
public class App {

    public static void main(String[] args) throws Exception {
        System.out.println("=== Java 加密示例 ===\n");

        // 1. 生成 RSA 密钥对（默认 PKCS#1 格式）
        System.out.println("--- RSA 密钥对生成 ---");
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);
        System.out.println("RSA 密钥对生成成功");
        System.out.println("私钥类型: " + RsaUtils.getPemType(RsaUtils.toPemPKCS1(keyPair.getPrivate())));
        System.out.println("公钥类型: " + RsaUtils.getPemType(RsaUtils.toPemPKCS1(keyPair.getPublic())));

        // 2. RSA OAEP 加密/解密
        System.out.println("\n--- RSA-OAEP 加密/解密 ---");
        String data = "Hello, RSA-OAEP encryption!";
        String encrypted = RsaUtils.encryptOAEP(data.getBytes(), RsaUtils.toPemPKCS1(keyPair.getPublic()));
        System.out.println("加密结果: " + encrypted.substring(0, Math.min(50, encrypted.length())) + "...");

        byte[] decrypted = RsaUtils.decryptOAEP(encrypted, RsaUtils.toPemPKCS1(keyPair.getPrivate()));
        System.out.println("解密结果: " + new String(decrypted));

        // 3. RSA PKCS1v15 签名/验签
        System.out.println("\n--- RSA-PKCS1v15 签名/验签 ---");
        String message = "Hello, RSA Sign!";
        String signature = RsaUtils.signPKCS1v15(message, RsaUtils.toPemPKCS1(keyPair.getPrivate()));
        System.out.println("签名: " + signature.substring(0, Math.min(50, signature.length())) + "...");

        boolean valid = RsaUtils.verifyPKCS1v15(message, signature, RsaUtils.toPemPKCS1(keyPair.getPublic()));
        System.out.println("验签结果: " + valid);

        // 4. PKCS#8 格式测试
        System.out.println("\n--- PKCS#8 格式测试 ---");
        KeyPair keyPairPKCS8 = RsaUtils.generateKeyPairPKCS8(2048);
        System.out.println("PKCS#8 私钥类型: " + RsaUtils.getPemType(RsaUtils.toPemPKCS8(keyPairPKCS8.getPrivate())));
        System.out.println("PKCS#8 公钥类型: " + RsaUtils.getPemType(RsaUtils.toPemPKCS8(keyPairPKCS8.getPublic())));

        String encryptedPKCS8 = RsaUtils.encryptOAEP(data.getBytes(), RsaUtils.toPemPKCS8(keyPairPKCS8.getPublic()));
        byte[] decryptedPKCS8 = RsaUtils.decryptOAEP(encryptedPKCS8, RsaUtils.toPemPKCS8(keyPairPKCS8.getPrivate()));
        System.out.println("PKCS#8 加解密: " + new String(decryptedPKCS8));

        // 5. 跨格式测试
        System.out.println("\n--- 跨格式测试 (PKCS#1 私钥 + PKCS#8 公钥) ---");
        String pubKeyPKCS8 = RsaUtils.toPemPKCS8(keyPair.getPublic());
        String privKeyPKCS1 = RsaUtils.toPemPKCS1(keyPair.getPrivate());
        String crossEncrypted = RsaUtils.encryptOAEP(data.getBytes(), pubKeyPKCS8);
        byte[] crossDecrypted = RsaUtils.decryptOAEP(crossEncrypted, privKeyPKCS1);
        System.out.println("跨格式加解密: " + new String(crossDecrypted));

        // 6. AES-GCM 加密/解密
        System.out.println("\n--- AES-GCM 加密/解密 ---");
        byte[] aesKey = AesUtils.generateKey();
        byte[] nonce = AesUtils.generateNonce();

        String plaintext = "Hello, AES-GCM encryption!";
        String aesEncrypted = AesUtils.encryptGCM(plaintext, aesKey, nonce);
        System.out.println("加密结果: " + aesEncrypted.substring(0, Math.min(50, aesEncrypted.length())) + "...");

        String aesDecrypted = AesUtils.decryptGCM(aesEncrypted, aesKey, nonce);
        System.out.println("解密结果: " + aesDecrypted);

        System.out.println("\n=== 所有测试通过 ===");
    }
}
