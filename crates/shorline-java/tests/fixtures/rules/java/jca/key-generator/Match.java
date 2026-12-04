package org.harborline.vault;

import java.security.GeneralSecurityException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Secret keys made for the vault. */
final class VaultKeys {
    SecretKey recordKey() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    SecretKey sealKey() throws GeneralSecurityException {
        return KeyGenerator.getInstance("HmacSHA256").generateKey();
    }

    SecretKey archiveKey() throws GeneralSecurityException {
        return KeyGenerator.getInstance("DESede").generateKey();
    }

    SecretKey streamKey() throws GeneralSecurityException {
        return KeyGenerator.getInstance("ChaCha20").generateKey();
    }
}
