package org.acme.billing.security;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;

final class CryptoSupport {

    static final int AES_KEY_BYTES = 16;
    static final String DIGEST = "SHA-512";

    private CryptoSupport() {}

    static KeyPair dsaPair() throws GeneralSecurityException {
        var gen = KeyPairGenerator.getInstance("DSA");
        gen.initialize(2048);
        return gen.generateKeyPair();
    }

    static KeyPair rsa(int size) throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
        g.initialize(size);
        return g.generateKeyPair();
    }

    static KeyPair invoiceSigner() throws GeneralSecurityException {
        return rsa(3072);
    }

    static KeyAgreement agreement() throws GeneralSecurityException {
        return KeyAgreement.getInstance("ECDH");
    }

    static SecretKey randomKey() {
        byte[] raw = new byte[AES_KEY_BYTES];
        new SecureRandom().nextBytes(raw);
        return new SecretKeySpec(raw, "AES");
    }

    static byte[] digest(String s) throws GeneralSecurityException {
        return MessageDigest.getInstance(DIGEST).digest(s.getBytes(UTF_8));
    }

    static Cipher streamCipher() throws GeneralSecurityException {
        return Cipher.getInstance("ARCFOUR");
    }

    static Signature verifier(PublicKey key) throws GeneralSecurityException {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initVerify(key);
        return sig;
    }

    static Mac mac(byte[] k) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(k, "HmacSHA256"));
        return m;
    }

    static Cipher gcm(SecretKey key, byte[] iv) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        return c;
    }
}
