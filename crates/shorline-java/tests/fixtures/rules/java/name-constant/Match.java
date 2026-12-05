package org.harborline.config;

/** Algorithm names the service hands to its crypto wrapper. */
final class CryptoNames {
    static final String TOKEN_SIGNATURE = "SHA256withECDSA";
    static final String PAYLOAD = "AES/GCM/NoPadding";
    public static final String DIGEST = "SHA-256";

    interface Legacy {
        String WRAP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
        String PROBABILISTIC = "RSASSA-PSS";
    }
}
