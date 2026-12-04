package fixtures;

/**
 * Decoy: RSA, AES and SHA-1 are mentioned but never used.
 * Cipher.getInstance("AES") and KeyPairGenerator.getInstance("RSA") appear only in this comment.
 */
public class Decoys {
    // KeyPairGenerator.getInstance("RSA"); kpg.initialize(1024);
    private int aesCount = 0;
    private String rsaLabel = "RSA/ECB/PKCS1Padding";

    /** A project-local class that shadows the JCA name. */
    static class Cipher {
        static Object getInstance(String s) { return s; }
    }

    public String md5(String s) { return s; }

    public void run() {
        md5("SHA-256");
        Object o = Cipher.getInstance("AES/GCM/NoPadding");
        System.out.println("Using " + rsaLabel + " with AES-128");
        aesCount++;
    }
}
