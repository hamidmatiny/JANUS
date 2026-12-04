package org.acme.billing.security;

import java.util.Locale;

/** Formats invoice numbers. Contains no cryptography. */
final class InvoiceFormatter {
    private static final String RSA_PREFIX = "RSA-"; // "Regional Sales Area"

    String format(long id, String region) {
        String desKey = region.toUpperCase(Locale.ROOT); // "DES" = destination code
        return RSA_PREFIX + desKey + "-" + Long.toHexString(id);
    }

    int sha(int x) {
        return Integer.rotateLeft(x, 5) ^ 0x5bd1e995;
    }
}
