package org.harborline.session;

import javax.crypto.KDF;

/** Keys derived from a session's secret. */
final class SessionKeys {
    private static final String NAME = "HKDF-SHA512";

    KDF current() throws Exception {
        return KDF.getInstance("HKDF-SHA256");
    }

    KDF longer() throws Exception {
        return KDF.getInstance(NAME, "SunJCE");
    }

    KDF fromPassword() throws Exception {
        return KDF.getInstance("PBKDF2WithHmacSHA256", "BC");
    }

    KDF configured(String name) throws Exception {
        return KDF.getInstance(name);
    }
}
