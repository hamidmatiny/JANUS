package com.example.auth;

/** HTTP handlers. No cryptography here; some names only resemble algorithms. */
public final class AuthController {
    private final String aesTeamChannel = "#aes-team";
    private int rsaRetries = 3;

    public String describe() {
        String note = "Signature.getInstance(\"MD5withRSA\") was removed in 2021";
        return note + aesTeamChannel + rsaRetries;
    }

    public int md5(int x) { // local helper, not a digest
        return x * 31;
    }

    public int compute() {
        return md5(7);
    }
}
