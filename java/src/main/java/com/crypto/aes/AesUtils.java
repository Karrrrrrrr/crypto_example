package com.crypto.aes;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * AES 加密/解密工具类
 * 支持 AES-GCM（带认证加密）模式
 */
public class AesUtils {

    private static final int GCM_KEY_SIZE = 32;   // 256 位密钥
    private static final int GCM_NONCE_SIZE = 12; // 96 位 nonce
    private static final int GCM_TAG_SIZE = 128;  // 128 位认证标签

    /**
     * AES-GCM 加密
     *
     * @param plaintext 明文
     * @param key       32 字节密钥
     * @param nonce     12 字节随机数（每次加密应使用新的随机 nonce）
     * @return Base64 编码的密文
     */
    public static String encryptGCM(String plaintext, byte[] key, byte[] nonce) throws Exception {
        if (key.length != GCM_KEY_SIZE) {
            throw new IllegalArgumentException("密钥长度必须是 " + GCM_KEY_SIZE + " 字节");
        }
        if (nonce.length != GCM_NONCE_SIZE) {
            throw new IllegalArgumentException("Nonce 长度必须是 " + GCM_NONCE_SIZE + " 字节");
        }

        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, gcmSpec);

        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        return Base64.getEncoder().encodeToString(ciphertext);
    }

    /**
     * AES-GCM 解密
     *
     * @param base64Ciphertext Base64 编码的密文
     * @param key              32 字节密钥
     * @param nonce            12 字节随机数（必须与加密时相同）
     * @return 解密后的明文
     */
    public static String decryptGCM(String base64Ciphertext, byte[] key, byte[] nonce) throws Exception {
        if (key.length != GCM_KEY_SIZE) {
            throw new IllegalArgumentException("密钥长度必须是 " + GCM_KEY_SIZE + " 字节");
        }
        if (nonce.length != GCM_NONCE_SIZE) {
            throw new IllegalArgumentException("Nonce 长度必须是 " + GCM_NONCE_SIZE + " 字节");
        }

        SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
        GCMParameterSpec gcmSpec = new GCMParameterSpec(GCM_TAG_SIZE, nonce);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec, gcmSpec);

        byte[] ciphertext = Base64.getDecoder().decode(base64Ciphertext);
        byte[] plaintext = cipher.doFinal(ciphertext);

        return new String(plaintext);
    }

    /**
     * 生成随机 AES 密钥
     *
     * @return 32 字节随机密钥
     */
    public static byte[] generateKey() {
        byte[] key = new byte[GCM_KEY_SIZE];
        new SecureRandom().nextBytes(key);
        return key;
    }

    /**
     * 生成随机 GCM Nonce
     *
     * @return 12 字节随机 nonce
     */
    public static byte[] generateNonce() {
        byte[] nonce = new byte[GCM_NONCE_SIZE];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }
}
