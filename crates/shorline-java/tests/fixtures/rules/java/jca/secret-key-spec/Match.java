package org.harborline.vault;

import java.security.SecureRandom;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

/** Keys built from bytes for the vault's records. */
final class RecordKeys {
    private static final int WRAP_KEY_BYTES = 32;

    SecretKey fresh(SecureRandom random) {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        return new SecretKeySpec(bytes, "AES");
    }

    SecretKey wrapping(SecureRandom random) {
        byte[] bytes = new byte[WRAP_KEY_BYTES];
        random.nextBytes(bytes);
        return new SecretKeySpec(bytes, "AES");
    }

    SecretKey loaded(byte[] stored) {
        String macName = "HmacSHA256";
        return new SecretKeySpec(stored, macName);
    }

    SecretKey fromRecord(byte[] record) {
        return new SecretKeySpec(record, 4, 24, "DESede");
    }

    SecretKey named(byte[] stored, String algorithm) {
        return new javax.crypto.spec.SecretKeySpec(stored, algorithm);
    }
}
