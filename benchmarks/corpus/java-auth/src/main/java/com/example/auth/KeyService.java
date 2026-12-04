package com.example.auth;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

public final class KeyService {
    private static final String SIG_ALG = "SHA384withECDSA";
    private static final int LEGACY_BITS = 1024;

    public KeyPair rsaKeyPair(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(bits);
        return kpg.generateKeyPair();
    }

    public KeyPair tokenKeys() throws Exception {
        return rsaKeyPair(2048);
    }

    public KeyPair legacyKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(LEGACY_BITS);
        return kpg.generateKeyPair();
    }

    public KeyPair ecKeys() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp384r1"));
        return kpg.generateKeyPair();
    }

    public byte[] sign(KeyPair kp, byte[] data) throws Exception {
        Signature s = Signature.getInstance(SIG_ALG);
        s.initSign(kp.getPrivate());
        s.update(data);
        return s.sign();
    }

    public byte[] encryptSession(byte[] key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"));
        return c.doFinal(data);
    }

    public SecretKey newDataKey() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        return kg.generateKey();
    }

    public byte[] legacyDecrypt(byte[] key, byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("DESede/ECB/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return c.doFinal(data);
    }

    public byte[] apiMac(byte[] key, byte[] msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA512");
        mac.init(new SecretKeySpec(key, "HmacSHA512"));
        return mac.doFinal(msg);
    }

    public byte[] fingerprint(byte[] cert) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-1").digest(cert);
    }

    public byte[] checksum(byte[] data) throws Exception {
        String alg = System.getProperty("checksum.alg", "SHA-256");
        return MessageDigest.getInstance(alg).digest(data);
    }
}
