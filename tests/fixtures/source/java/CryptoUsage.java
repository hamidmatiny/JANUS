package fixtures;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import javax.crypto.*;
import javax.crypto.spec.SecretKeySpec;

/** Fixture: planted crypto usage. Each expected finding carries an `expect:` marker. */
public class CryptoUsage {
    private static final int RSA_BITS = 2048;

    public void run() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: rsa:2048
        kpg.initialize(RSA_BITS);
        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA"); // expect: rsa:1024
        weak.initialize(1024);
        KeyPairGenerator ecg = KeyPairGenerator.getInstance("EC"); // expect: ec:256
        ecg.initialize(new ECGenParameterSpec("secp256r1")); // expect: ec:256
        Cipher c1 = Cipher.getInstance("AES/CBC/PKCS5Padding"); // expect: aes
        Cipher c2 = Cipher.getInstance("DESede/ECB/PKCS5Padding"); // expect: 3des
        KeyGenerator kg = KeyGenerator.getInstance("AES"); // expect: aes:128
        kg.init(128);
        MessageDigest md = MessageDigest.getInstance("SHA-1"); // expect: sha1
        Mac mac = Mac.getInstance("HmacSHA256"); // expect: sha256
        Signature s = Signature.getInstance("SHA256withECDSA"); // expect: ecdsa, sha256
        byte[] raw = new byte[32];
        SecretKeySpec spec = new SecretKeySpec(raw, "AES"); // expect: aes:256
        KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-DSA-87"); // expect: ml-dsa
        javax.net.ssl.SSLContext ctx = javax.net.ssl.SSLContext.getInstance("TLSv1.1"); // expect: tls1.1
    }
}
