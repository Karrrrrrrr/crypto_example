package com.crypto;

import com.crypto.rsa.RsaUtils;
import com.crypto.aes.AesUtils;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import java.security.KeyPair;

/**
 * 加密函数测试用例
 */
public class RsaUtilsTest {

    @Test
    void testGenerateKeyPair() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);
        assertNotNull(keyPair.getPublic());
        assertNotNull(keyPair.getPrivate());
        System.out.println("\nRSA 密钥对生成成功");
    }

    @Test
    void testEncryptOAEP() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);
        byte[] data = "Hello, RSA-OAEP encryption!".getBytes();

        // 使用 PKCS#1 格式
        String encrypted = RsaUtils.encryptOAEP(data, RsaUtils.toPemPKCS1(keyPair.getPublic()));
        assertNotNull(encrypted);

        byte[] decrypted = RsaUtils.decryptOAEP(encrypted, RsaUtils.toPemPKCS1(keyPair.getPrivate()));
        assertArrayEquals(data, decrypted);
        System.out.println("\nRSA-OAEP 加密/解密成功");
    }

    @Test
    void testSignPKCS1v15() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);
        String message = "Hello, RSA Sign!";

        String signature = RsaUtils.signPKCS1v15(message, RsaUtils.toPemPKCS1(keyPair.getPrivate()));
        assertNotNull(signature);

        boolean valid = RsaUtils.verifyPKCS1v15(message, signature, RsaUtils.toPemPKCS1(keyPair.getPublic()));
        assertTrue(valid);
        System.out.println("\nRSA-PKCS1v15 签名/验签成功");
    }

    @Test
    void testPKCS1Format() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPairPKCS1(2048);
        String pubPem = RsaUtils.toPemPKCS1(keyPair.getPublic());
        String privPem = RsaUtils.toPemPKCS1(keyPair.getPrivate());

        assertTrue(pubPem.contains("BEGIN RSA PUBLIC KEY"));
        assertTrue(privPem.contains("BEGIN RSA PRIVATE KEY"));

        byte[] data = "Hello, PKCS#1 test!".getBytes();
        String encrypted = RsaUtils.encryptOAEP(data, pubPem);
        byte[] decrypted = RsaUtils.decryptOAEP(encrypted, privPem);
        assertArrayEquals(data, decrypted);
        System.out.println("\nPKCS#1 格式测试通过");
    }

    @Test
    void testPKCS8Format() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPairPKCS8(2048);
        String pubPem = RsaUtils.toPemPKCS8(keyPair.getPublic());
        String privPem = RsaUtils.toPemPKCS8(keyPair.getPrivate());

        assertTrue(pubPem.contains("BEGIN PUBLIC KEY"));
        assertTrue(privPem.contains("BEGIN PRIVATE KEY"));

        byte[] data = "Hello, PKCS#8 test!".getBytes();
        String encrypted = RsaUtils.encryptOAEP(data, pubPem);
        byte[] decrypted = RsaUtils.decryptOAEP(encrypted, privPem);
        assertArrayEquals(data, decrypted);
        System.out.println("\nPKCS#8 格式测试通过");
    }

    @Test
    void testCrossFormat() throws Exception {
        // PKCS#1 私钥 + PKCS#8 公钥
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);
        String pubPemPKCS8 = RsaUtils.toPemPKCS8(keyPair.getPublic());
        String privPemPKCS1 = RsaUtils.toPemPKCS1(keyPair.getPrivate());

        byte[] data = "Hello, cross-format test!".getBytes();
        String encrypted = RsaUtils.encryptOAEP(data, pubPemPKCS8);
        byte[] decrypted = RsaUtils.decryptOAEP(encrypted, privPemPKCS1);
        assertArrayEquals(data, decrypted);
        System.out.println("\n跨格式测试通过");
    }

    @Test
    void testGetPEMType() throws Exception {
        KeyPair keyPair = RsaUtils.generateKeyPair(2048);

        String pkcs1Priv = RsaUtils.toPemPKCS1(keyPair.getPrivate());
        String pkcs8Priv = RsaUtils.toPemPKCS8(keyPair.getPrivate());

        assertEquals("PKCS1", RsaUtils.getPemType(pkcs1Priv));
        assertEquals("PKCS8", RsaUtils.getPemType(pkcs8Priv));
        assertEquals("UNKNOWN", RsaUtils.getPemType("invalid"));
        System.out.println("\nPEM 类型检测通过");
    }

    @Test
    void testAESGCM() throws Exception {
        byte[] key = AesUtils.generateKey();
        byte[] nonce = AesUtils.generateNonce();
        String plaintext = "Hello, AES-GCM encryption!";

        String encrypted = AesUtils.encryptGCM(plaintext, key, nonce);
        assertNotNull(encrypted);

        String decrypted = AesUtils.decryptGCM(encrypted, key, nonce);
        assertEquals(plaintext, decrypted);
        System.out.println("\nAES-GCM 测试通过");
    }
}
