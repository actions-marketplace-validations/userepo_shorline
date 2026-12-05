package org.harborline.config;

/** Constants that are not algorithm names, or not ones to report. */
final class NotNames {
    // Also a key type, a protocol label or a column name.
    static final String KEY_TYPE = "EC";
    static final String HEADER = "RSA";
    static final String GROUP = "DH";
    static final String SHORT_HASH = "SHA";

    static final String GREETING = "hello";
    static final String UNFAMILIAR = "Blowfish/CBC/PKCS5Padding";
    static final int SIZE = 2048;
    static final Object NOT_TEXT = "AES";
    static String changeable = "AES";
    final String perInstance = "AES";

    void local() {
        final String name = "AES";
    }

    Object anonymous() {
        return new Object() {
            static final String INSIDE = "AES";
        };
    }
}
