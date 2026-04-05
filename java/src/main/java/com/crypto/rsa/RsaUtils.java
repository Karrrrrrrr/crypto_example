package com.crypto.rsa;

import java.io.IOException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource.PSpecified;

/**
 * RSA 加密/解密工具类
 * 自动支持 PKCS#1 和 PKCS#8 格式的密钥
 *
 * PEM 格式:
 * - PKCS#1: BEGIN RSA PRIVATE KEY / BEGIN RSA PUBLIC KEY
 * - PKCS#8: BEGIN PRIVATE KEY / BEGIN PUBLIC KEY
 */
public class RsaUtils {

    // PEM 格式正则表达式
    private static final Pattern PKCS8_PRIVATE_KEY_PATTERN =
            Pattern.compile("-----BEGIN PRIVATE KEY-----(.+?)-----END PRIVATE KEY-----", Pattern.DOTALL);
    private static final Pattern PKCS1_PRIVATE_KEY_PATTERN =
            Pattern.compile("-----BEGIN RSA PRIVATE KEY-----(.+?)-----END RSA PRIVATE KEY-----", Pattern.DOTALL);
    private static final Pattern PKCS8_PUBLIC_KEY_PATTERN =
            Pattern.compile("-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----", Pattern.DOTALL);
    private static final Pattern PKCS1_PUBLIC_KEY_PATTERN =
            Pattern.compile("-----BEGIN RSA PUBLIC KEY-----(.+?)-----END RSA PUBLIC KEY-----", Pattern.DOTALL);

    /**
     * 生成 RSA 密钥对（默认 PKCS#1 格式）
     *
     * @param keySize 密钥位数，建议 2048 或 4096
     * @return KeyPair，包含 PKCS#1 格式的公钥和私钥
     */
    public static KeyPair generateKeyPair(int keySize) throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(keySize);
        return keyGen.generateKeyPair();
    }

    /**
     * 生成 PKCS#1 格式的密钥对
     * 私钥: BEGIN RSA PRIVATE KEY
     * 公钥: BEGIN RSA PUBLIC KEY
     */
    public static KeyPair generateKeyPairPKCS1(int keySize) throws Exception {
        return generateKeyPair(keySize);
    }

    /**
     * 生成 PKCS#8 格式的密钥对
     * 私钥: BEGIN PRIVATE KEY
     * 公钥: BEGIN PUBLIC KEY
     */
    public static KeyPair generateKeyPairPKCS8(int keySize) throws Exception {
        KeyPair pkcs1Pair = generateKeyPair(keySize);
        String privateKeyPem = toPemPKCS8(pkcs1Pair.getPrivate());
        String publicKeyPem = toPemPKCS8(pkcs1Pair.getPublic());
        return new KeyPair(
                parsePublicKey(publicKeyPem),
                parsePrivateKey(privateKeyPem)
        );
    }

    /**
     * RSA-OAEP 加密
     * 自动支持 PKCS#1 和 PKCS#8 格式的公钥
     *
     * @param data          明文数据
     * @param publicKeyPem  PEM 格式公钥
     * @return Base64 编码的密文
     */
    public static String encryptOAEP(byte[] data, String publicKeyPem) throws Exception {
        PublicKey publicKey = parsePublicKey(publicKeyPem);

        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256", "MGF1", new MGF1ParameterSpec("SHA-256"), PSpecified.DEFAULT);
        cipher.init(Cipher.ENCRYPT_MODE, publicKey, oaepParams);

        byte[] encrypted = cipher.doFinal(data);
        return Base64.getEncoder().encodeToString(encrypted);
    }

    /**
     * RSA-OAEP 解密
     * 自动支持 PKCS#1 和 PKCS#8 格式的私钥
     *
     * @param base64Data Base64 编码的密文
     * @param privateKeyPem PEM 格式私钥
     * @return 明文数据
     */
    public static byte[] decryptOAEP(String base64Data, String privateKeyPem) throws Exception {
        PrivateKey privateKey = parsePrivateKey(privateKeyPem);
        byte[] encrypted = Base64.getDecoder().decode(base64Data);

        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        OAEPParameterSpec oaepParams = new OAEPParameterSpec(
                "SHA-256", "MGF1", new MGF1ParameterSpec("SHA-256"), PSpecified.DEFAULT);
        cipher.init(Cipher.DECRYPT_MODE, privateKey, oaepParams);

        return cipher.doFinal(encrypted);
    }

    /**
     * RSA-PKCS1v15 签名
     * 自动支持 PKCS#1 和 PKCS#8 格式的私钥
     *
     * @param data          要签名的数据
     * @param privateKeyPem PEM 格式私钥
     * @return Base64 编码的签名
     */
    public static String signPKCS1v15(String data, String privateKeyPem) throws Exception {
        PrivateKey privateKey = parsePrivateKey(privateKeyPem);

        Signature signature = Signature.getInstance("SHA256WithRSA");
        signature.initSign(privateKey);
        signature.update(data.getBytes());
        byte[] signBytes = signature.sign();

        return Base64.getEncoder().encodeToString(signBytes);
    }

    /**
     * RSA-PKCS1v15 验签
     * 自动支持 PKCS#1 和 PKCS#8 格式的公钥
     *
     * @param data          原始数据
     * @param base64Sign    Base64 编码的签名
     * @param publicKeyPem  PEM 格式公钥
     * @return 验签是否成功
     */
    public static boolean verifyPKCS1v15(String data, String base64Sign, String publicKeyPem) {
        try {
            PublicKey publicKey = parsePublicKey(publicKeyPem);
            byte[] signatureBytes = Base64.getDecoder().decode(base64Sign);

            Signature signature = Signature.getInstance("SHA256WithRSA");
            signature.initVerify(publicKey);
            signature.update(data.getBytes());

            return signature.verify(signatureBytes);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * 解析 PEM 格式公钥，自动检测 PKCS#1 或 PKCS#8 格式
     */
    public static PublicKey parsePublicKey(String publicKeyPem) throws Exception {
        Matcher pkcs8Matcher = PKCS8_PUBLIC_KEY_PATTERN.matcher(publicKeyPem);
        Matcher pkcs1Matcher = PKCS1_PUBLIC_KEY_PATTERN.matcher(publicKeyPem);

        byte[] keyBytes;

        if (pkcs8Matcher.find()) {
            // PKCS#8 格式 (BEGIN PUBLIC KEY)
            keyBytes = Base64.getDecoder().decode(pkcs8Matcher.group(1).replaceAll("\\s", ""));
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(keyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePublic(keySpec);
        } else if (pkcs1Matcher.find()) {
            // PKCS#1 格式 (BEGIN RSA PUBLIC KEY)
            // 需要添加 PKCS#8 头
            keyBytes = Base64.getDecoder().decode(pkcs1Matcher.group(1).replaceAll("\\s", ""));
            return decodePKCS1PublicKey(keyBytes);
        } else {
            throw new IllegalArgumentException("无效的公钥格式");
        }
    }

    /**
     * 解析 PEM 格式私钥，自动检测 PKCS#1 或 PKCS#8 格式
     */
    public static PrivateKey parsePrivateKey(String privateKeyPem) throws Exception {
        Matcher pkcs8Matcher = PKCS8_PRIVATE_KEY_PATTERN.matcher(privateKeyPem);
        Matcher pkcs1Matcher = PKCS1_PRIVATE_KEY_PATTERN.matcher(privateKeyPem);

        byte[] keyBytes;

        if (pkcs8Matcher.find()) {
            // PKCS#8 格式 (BEGIN PRIVATE KEY)
            keyBytes = Base64.getDecoder().decode(pkcs8Matcher.group(1).replaceAll("\\s", ""));
            PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(keyBytes);
            KeyFactory keyFactory = KeyFactory.getInstance("RSA");
            return keyFactory.generatePrivate(keySpec);
        } else if (pkcs1Matcher.find()) {
            // PKCS#1 格式 (BEGIN RSA PRIVATE KEY)
            keyBytes = Base64.getDecoder().decode(pkcs1Matcher.group(1).replaceAll("\\s", ""));
            return decodePKCS1PrivateKey(keyBytes);
        } else {
            throw new IllegalArgumentException("无效的私钥格式");
        }
    }

    /**
     * 将私钥转换为 PKCS#8 格式 PEM
     */
    public static String toPemPKCS8(PrivateKey privateKey) {
        String header = "-----BEGIN PRIVATE KEY-----\n";
        String footer = "\n-----END PRIVATE KEY-----";
        byte[] encoded = Base64.getEncoder().encode(privateKey.getEncoded());
        return header + wrapBase64(encoded) + footer;
    }

    /**
     * 将公钥转换为 PKCS#8 格式 PEM
     */
    public static String toPemPKCS8(PublicKey publicKey) {
        String header = "-----BEGIN PUBLIC KEY-----\n";
        String footer = "\n-----END PUBLIC KEY-----";
        byte[] encoded = Base64.getEncoder().encode(publicKey.getEncoded());
        return header + wrapBase64(encoded) + footer;
    }

    /**
     * 将私钥转换为 PKCS#1 格式 PEM
     */
    public static String toPemPKCS1(PrivateKey privateKey) throws Exception {
        if (!(privateKey instanceof RSAPrivateKey)) {
            throw new IllegalArgumentException("不是 RSA 私钥");
        }
        RSAPrivateKey rsaKey = (RSAPrivateKey) privateKey;

        // 构建 PKCS#1 RSAPrivateKey ASN.1 结构
        byte[] pkcs1Key = encodePKCS1PrivateKey(rsaKey);

        String header = "-----BEGIN RSA PRIVATE KEY-----\n";
        String footer = "\n-----END RSA PRIVATE KEY-----";
        byte[] encoded = Base64.getEncoder().encode(pkcs1Key);
        return header + wrapBase64(encoded) + footer;
    }

    /**
     * 将公钥转换为 PKCS#1 格式 PEM
     */
    public static String toPemPKCS1(PublicKey publicKey) throws Exception {
        if (!(publicKey instanceof RSAPublicKey)) {
            throw new IllegalArgumentException("不是 RSA 公钥");
        }
        RSAPublicKey rsaKey = (RSAPublicKey) publicKey;

        // 构建 PKCS#1 RSAPublicKey ASN.1 结构
        byte[] pkcs1Key = encodePKCS1PublicKey(rsaKey);

        String header = "-----BEGIN RSA PUBLIC KEY-----\n";
        String footer = "\n-----END RSA PUBLIC KEY-----";
        byte[] encoded = Base64.getEncoder().encode(pkcs1Key);
        return header + wrapBase64(encoded) + footer;
    }

    /**
     * 获取 PEM 密钥类型
     *
     * @return "PKCS1", "PKCS8", 或 "UNKNOWN"
     */
    public static String getPemType(String pem) {
        if (PKCS8_PRIVATE_KEY_PATTERN.matcher(pem).find() ||
                PKCS8_PUBLIC_KEY_PATTERN.matcher(pem).find()) {
            return "PKCS8";
        } else if (PKCS1_PRIVATE_KEY_PATTERN.matcher(pem).find() ||
                PKCS1_PUBLIC_KEY_PATTERN.matcher(pem).find()) {
            return "PKCS1";
        }
        return "UNKNOWN";
    }

    /**
     * 导出公钥为 PKCS#1 格式
     */
    public static String exportPublicKeyPKCS1(PublicKey publicKey) throws Exception {
        return toPemPKCS1(publicKey);
    }

    /**
     * 导出公钥为 PKCS#8 格式
     */
    public static String exportPublicKeyPKCS8(PublicKey publicKey) {
        return toPemPKCS8(publicKey);
    }

    // ==================== 私有方法 ====================

    /**
     * 从 PKCS#1 字节数组解码公钥
     */
    private static PublicKey decodePKCS1PublicKey(byte[] pkcs1Key) throws Exception {
        // PKCS#1 RSAPublicKey = SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        // 需要添加 ASN.1 头才能被 KeyFactory 解析

        // 计算新数组长度: 原长度 + ASN.1 头部长度
        // Sequence (1) + Length (1-3) + BitString (1) + Length (1-3) + unused bits (1) + 原内容
        int newLength = pkcs1Key.length + 4 + (pkcs1Key.length > 127 ? 2 : 1);
        byte[] pkcs8Key = new byte[newLength];

        int offset = 0;
        pkcs8Key[offset++] = 0x30; // SEQUENCE
        if (newLength > 255) {
            pkcs8Key[offset++] = (byte) 0x82;
            pkcs8Key[offset++] = (byte) ((newLength >> 8) & 0xFF);
            pkcs8Key[offset++] = (byte) (newLength & 0xFF);
        } else if (newLength > 127) {
            pkcs8Key[offset++] = (byte) 0x81;
            pkcs8Key[offset++] = (byte) newLength;
        } else {
            pkcs8Key[offset++] = (byte) newLength;
        }

        // 算法标识: RSA
        pkcs8Key[offset++] = 0x30; // SEQUENCE
        pkcs8Key[offset++] = 0x0D; // 长度 13
        pkcs8Key[offset++] = 0x06; // OBJECT IDENTIFIER
        pkcs8Key[offset++] = 0x09; // 长度 9
        byte[] rsaOid = new byte[]{0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01};
        System.arraycopy(rsaOid, 0, pkcs8Key, offset, 9);
        offset += 9;
        pkcs8Key[offset++] = 0x05; // NULL
        pkcs8Key[offset++] = 0x00;

        // BIT STRING 包装
        pkcs8Key[offset++] = 0x03; // BIT STRING
        int bitStringLength = pkcs1Key.length + 1;
        if (bitStringLength > 255) {
            pkcs8Key[offset++] = (byte) 0x82;
            pkcs8Key[offset++] = (byte) ((bitStringLength >> 8) & 0xFF);
            pkcs8Key[offset++] = (byte) (bitStringLength & 0xFF);
        } else if (bitStringLength > 127) {
            pkcs8Key[offset++] = (byte) 0x81;
            pkcs8Key[offset++] = (byte) bitStringLength;
        } else {
            pkcs8Key[offset++] = (byte) bitStringLength;
        }
        pkcs8Key[offset++] = 0x00; // 未使用的位数

        // 复制原 PKCS#1 内容
        System.arraycopy(pkcs1Key, 0, pkcs8Key, offset, pkcs1Key.length);

        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(pkcs8Key);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePublic(keySpec);
    }

    /**
     * 从 PKCS#1 字节数组解码私钥
     */
    private static PrivateKey decodePKCS1PrivateKey(byte[] pkcs1Key) throws Exception {
        // PKCS#1 RSAPrivateKey 需要包装成 PKCS#8 才能被 KeyFactory 解析
        // PKCS#8 PrivateKeyInfo = SEQUENCE { algorithm AlgorithmIdentifier, privateKey OCTET STRING }

        // 计算序列长度
        int totalLength = 2 + 13 + 2 + pkcs1Key.length; // 最简单估算
        byte[] pkcs8Key = new byte[totalLength + 4];

        int offset = 0;
        pkcs8Key[offset++] = 0x30; // SEQUENCE

        // 计算完整长度
        int contentLength = 2 + 13 + 2 + 1 + pkcs1Key.length + 4;
        if (contentLength > 127) {
            pkcs8Key[offset++] = (byte) 0x82;
            pkcs8Key[offset++] = (byte) ((contentLength >> 8) & 0xFF);
            pkcs8Key[offset++] = (byte) (contentLength & 0xFF);
        } else {
            pkcs8Key[offset++] = (byte) contentLength;
        }

        // 算法标识
        pkcs8Key[offset++] = 0x30; // SEQUENCE
        pkcs8Key[offset++] = 0x0D;
        pkcs8Key[offset++] = 0x06; // OID
        pkcs8Key[offset++] = 0x09;
        byte[] rsaOid = new byte[]{0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x01, 0x01};
        System.arraycopy(rsaOid, 0, pkcs8Key, offset, 9);
        offset += 9;
        pkcs8Key[offset++] = 0x05; // NULL
        pkcs8Key[offset++] = 0x00;

        // OCTET STRING 包装私钥
        pkcs8Key[offset++] = 0x04; // OCTET STRING
        int octetLength = pkcs1Key.length + 4;
        if (octetLength > 255) {
            pkcs8Key[offset++] = (byte) 0x82;
            pkcs8Key[offset++] = (byte) ((octetLength >> 8) & 0xFF);
            pkcs8Key[offset++] = (byte) (octetLength & 0xFF);
        } else if (octetLength > 127) {
            pkcs8Key[offset++] = (byte) 0x81;
            pkcs8Key[offset++] = (byte) octetLength;
        } else {
            pkcs8Key[offset++] = (byte) octetLength;
        }

        // 版本 + 私钥内容
        pkcs8Key[offset++] = 0x30; // SEQUENCE
        int keyLength = pkcs1Key.length + 2;
        if (keyLength > 127) {
            pkcs8Key[offset++] = (byte) 0x82;
            pkcs8Key[offset++] = (byte) ((keyLength >> 8) & 0xFF);
            pkcs8Key[offset++] = (byte) (keyLength & 0xFF);
        } else {
            pkcs8Key[offset++] = (byte) keyLength;
        }
        pkcs8Key[offset++] = 0x02; // INTEGER (version)
        pkcs8Key[offset++] = 0x01;
        pkcs8Key[offset++] = 0x00; // version 0

        // 复制私钥内容
        System.arraycopy(pkcs1Key, 0, pkcs8Key, offset, pkcs1Key.length);

        PKCS8EncodedKeySpec keySpec = new PKCS8EncodedKeySpec(pkcs8Key);
        KeyFactory keyFactory = KeyFactory.getInstance("RSA");
        return keyFactory.generatePrivate(keySpec);
    }

    /**
     * 编码为 PKCS#1 公钥格式
     */
    private static byte[] encodePKCS1PublicKey(RSAPublicKey key) {
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        byte[] modulus = key.getModulus().toByteArray();
        byte[] exponent = key.getPublicExponent().toByteArray();

        // 去掉前导零
        if (modulus[0] == 0) {
            modulus = java.util.Arrays.copyOfRange(modulus, 1, modulus.length);
        }

        int totalLength = 2 + getIntegerLength(modulus) + 2 + getIntegerLength(exponent);
        byte[] result = new byte[2 + totalLength];

        int offset = 0;
        result[offset++] = 0x30; // SEQUENCE
        offset += writeLength(result, offset, totalLength);

        // modulus
        result[offset++] = 0x02; // INTEGER
        offset += writeLength(result, offset, modulus.length);
        System.arraycopy(modulus, 0, result, offset, modulus.length);
        offset += modulus.length;

        // exponent
        result[offset++] = 0x02; // INTEGER
        offset += writeLength(result, offset, exponent.length);
        System.arraycopy(exponent, 0, result, offset, exponent.length);

        return result;
    }

    /**
     * 编码为 PKCS#1 私钥格式
     */
    private static byte[] encodePKCS1PrivateKey(RSAPrivateKey key) {
        // RSAPrivateKey ::= SEQUENCE { version, modulus, publicExponent, privateExponent, prime1, prime2, ... }
        byte[] modulus = key.getModulus().toByteArray();
        byte[] publicExp = key.getPublicExponent().toByteArray();
        byte[] privateExp = key.getPrivateExponent().toByteArray();
        byte[] prime1 = key.getPrimeP().toByteArray();
        byte[] prime2 = key.getPrimeQ().toByteArray();
        byte[] exponent1 = key.getPrimeExponentP().toByteArray();
        byte[] exponent2 = key.getPrimeExponentQ().toByteArray();
        byte[] coefficient = key.getCrtCoefficient().toByteArray();

        // 去掉前导零
        if (modulus[0] == 0) modulus = java.util.Arrays.copyOfRange(modulus, 1, modulus.length);
        if (privateExp[0] == 0) privateExp = java.util.Arrays.copyOfRange(privateExp, 1, privateExp.length);
        if (prime1[0] == 0) prime1 = java.util.Arrays.copyOfRange(prime1, 1, prime1.length);
        if (prime2[0] == 0) prime2 = java.util.Arrays.copyOfRange(prime2, 1, prime2.length);
        if (exponent1[0] == 0) exponent1 = java.util.Arrays.copyOfRange(exponent1, 1, exponent1.length);
        if (exponent2[0] == 0) exponent2 = java.util.Arrays.copyOfRange(exponent2, 1, exponent2.length);
        if (coefficient[0] == 0) coefficient = java.util.Arrays.copyOfRange(coefficient, 1, coefficient.length);

        int contentLength = 2 + 3 + 2 + getIntegerLength(modulus) + modulus.length +
                2 + getIntegerLength(publicExp) + publicExp.length +
                2 + getIntegerLength(privateExp) + privateExp.length +
                2 + getIntegerLength(prime1) + prime1.length +
                2 + getIntegerLength(prime2) + prime2.length +
                2 + getIntegerLength(exponent1) + exponent1.length +
                2 + getIntegerLength(exponent2) + exponent2.length +
                2 + getIntegerLength(coefficient) + coefficient.length;

        byte[] result = new byte[2 + contentLength];
        int offset = 0;
        result[offset++] = 0x30; // SEQUENCE
        offset += writeLength(result, offset, contentLength);

        // version = 0
        result[offset++] = 0x02;
        result[offset++] = 0x01;
        result[offset++] = 0x00;

        // 写入各字段
        offset = writeInteger(result, offset, modulus);
        offset = writeInteger(result, offset, publicExp);
        offset = writeInteger(result, offset, privateExp);
        offset = writeInteger(result, offset, prime1);
        offset = writeInteger(result, offset, prime2);
        offset = writeInteger(result, offset, exponent1);
        offset = writeInteger(result, offset, exponent2);
        offset = writeInteger(result, offset, coefficient);

        return result;
    }

    private static int writeLength(byte[] data, int offset, int length) {
        if (length > 127) {
            data[offset++] = (byte) 0x82;
            data[offset++] = (byte) ((length >> 8) & 0xFF);
            data[offset++] = (byte) (length & 0xFF);
            return 3;
        } else {
            data[offset++] = (byte) length;
            return 1;
        }
    }

    private static int getIntegerLength(byte[] data) {
        if (data[0] == 0) return data.length;
        return data.length;
    }

    private static int writeInteger(byte[] data, int offset, byte[] value) {
        data[offset++] = 0x02;
        offset += writeLength(data, offset, value.length);
        System.arraycopy(value, 0, data, offset, value.length);
        return offset + value.length;
    }

    /**
     * Base64 编码换行处理（每64字符换行）
     */
    private static String wrapBase64(byte[] data) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < data.length; i += 64) {
            int end = Math.min(i + 64, data.length);
            sb.append(new String(data, i, end - i));
            if (end < data.length) {
                sb.append('\n');
            }
        }
        return sb.toString();
    }
}
