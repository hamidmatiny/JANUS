// Fixture: the same generator variable name reused across methods (key-size scoping).
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

public final class KeyScoping {
    static final int LEGACY_BITS = 1024;

    KeyPairGenerator rsaFromParameter(int bits) throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: rsa
        kpg.initialize(bits);
        return kpg;
    }

    KeyPairGenerator legacy() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // expect: rsa:1024
        kpg.initialize(LEGACY_BITS);
        return kpg;
    }

    KeyPairGenerator ecWithSpec() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // expect: ec:384
        kpg.initialize(new ECGenParameterSpec("secp384r1")); // expect: ec:384
        return kpg;
    }

    KeyPairGenerator ecWithoutInit() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC"); // expect: ec
        return kpg;
    }

    KeyPairGenerator initBeforeCreate(KeyPairGenerator kpg) throws Exception {
        kpg.initialize(2048);
        kpg = KeyPairGenerator.getInstance("DSA"); // expect: dsa
        return kpg;
    }
}
