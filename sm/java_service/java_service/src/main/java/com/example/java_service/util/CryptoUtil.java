package com.example.java_service.util;

import org.bouncycastle.crypto.engines.SM2Engine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPrivateKeyParameters;
import org.bouncycastle.jcajce.provider.asymmetric.ec.BCECPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

public class CryptoUtil {

    static {
        Security.addProvider(new BouncyCastleProvider());
    }

    // 生成SM2密钥对
    public static KeyPair generateSM2KeyPair() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC", "BC");
        gen.initialize(new ECGenParameterSpec("sm2p256v1"));
        return gen.generateKeyPair();
    }

    // SM2解密 - 显式使用C1C3C2模式，与gmssl一致
    public static byte[] decrypt(byte[] cipher, PrivateKey privKey) throws Exception {
        // 如果密文长度是112字节，手动添加04前缀
        byte[] cipherWithPrefix;
        if (cipher.length == 112) {
            cipherWithPrefix = new byte[113];
            cipherWithPrefix[0] = 0x04;  // 添加04前缀
            System.arraycopy(cipher, 0, cipherWithPrefix, 1, cipher.length);
        } else {
            cipherWithPrefix = cipher;
        }

        BCECPrivateKey bcPriv = (BCECPrivateKey) privKey;
        org.bouncycastle.jce.spec.ECParameterSpec spec = bcPriv.getParameters();
        ECDomainParameters domainParams = new ECDomainParameters(
                spec.getCurve(),
                spec.getG(),
                spec.getN(),
                spec.getH()
        );
        ECPrivateKeyParameters ecPriv = new ECPrivateKeyParameters(
                bcPriv.getD(),
                domainParams
        );
        SM2Engine engine = new SM2Engine(SM2Engine.Mode.C1C3C2);
        engine.init(false, ecPriv);
        return engine.processBlock(cipherWithPrefix, 0, cipherWithPrefix.length);
    }

    // SM2签名 - 保持使用JCE签名
    public static byte[] sign(byte[] data, PrivateKey privKey) throws Exception {
        Signature sm2Sign = Signature.getInstance("SM3withSM2", "BC");
        sm2Sign.initSign(privKey);
        sm2Sign.update(data);
        return sm2Sign.sign();
    }

    // SM3哈希
    public static byte[] sm3(byte[] data) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SM3", "BC");
        return digest.digest(data);
    }

    // HMAC-SM3
    public static byte[] hmacSM3(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HMAC-SM3", "BC");
        SecretKeySpec keySpec = new SecretKeySpec(key, "HMAC-SM3");
        mac.init(keySpec);
        return mac.doFinal(data);
    }

    // SM4-CBC加密
    public static byte[] sm4Encrypt(byte[] key, byte[] iv, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("SM4/CBC/PKCS7Padding", "BC");
        SecretKeySpec sm4Key = new SecretKeySpec(key, "SM4");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        cipher.init(Cipher.ENCRYPT_MODE, sm4Key, ivSpec);
        return cipher.doFinal(data);
    }

    // SM4-CBC解密
    public static byte[] sm4Decrypt(byte[] key, byte[] iv, byte[] cipher) throws Exception {
        Cipher c = Cipher.getInstance("SM4/CBC/PKCS7Padding", "BC");
        SecretKeySpec sm4Key = new SecretKeySpec(key, "SM4");
        IvParameterSpec ivSpec = new IvParameterSpec(iv);
        c.init(Cipher.DECRYPT_MODE, sm4Key, ivSpec);
        return c.doFinal(cipher);
    }

    // 辅助方法：拼接字节数组
    public static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    // long转8字节大端序
    public static byte[] longToBytes(long x) {
        ByteBuffer buffer = ByteBuffer.allocate(Long.BYTES);
        buffer.putLong(x);
        return buffer.array();
    }

    // 字节数组转long
    public static long bytesToLong(byte[] bytes) {
        ByteBuffer buffer = ByteBuffer.wrap(bytes);
        return buffer.getLong();
    }
}
