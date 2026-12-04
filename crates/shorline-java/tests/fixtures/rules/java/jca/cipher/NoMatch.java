package org.harborline.vault;

import org.harborline.text.Cipher;

/** A class that shares the name, and code that only mentions the real one. */
final class Rot13Notes {
    // Cipher.getInstance("AES/GCM/NoPadding") would be the real thing.
    static final String HINT = "Cipher.getInstance(\"AES\")";

    String scramble(String note) {
        Cipher cipher = Cipher.getInstance("ROT13");
        return cipher.apply(note);
    }

    int keyLimit() throws Exception {
        return javax.crypto.Cipher.getMaxAllowedKeyLength("AES");
    }
}
