package org.harborline.vault;

import java.security.GeneralSecurityException;
import javax.crypto.SecretKeyFactory;

/** Key factories for the secrets the vault stores and exports. */
final class VaultKeys {
    SecretKeyFactory legacyArchive() throws GeneralSecurityException {
        return SecretKeyFactory.getInstance("DESede");
    }

    SecretKeyFactory oldestExports() throws GeneralSecurityException {
        return SecretKeyFactory.getInstance("PBEWithMD5AndDES");
    }

    SecretKeyFactory exportsBefore2019() throws GeneralSecurityException {
        return SecretKeyFactory.getInstance("PBEWithSHA1AndDESede");
    }

    SecretKeyFactory exports() throws GeneralSecurityException {
        return SecretKeyFactory.getInstance("PBEWithHmacSHA256AndAES_256");
    }

    SecretKeyFactory passwords() throws GeneralSecurityException {
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }

    SecretKeyFactory configured(String algorithm, String provider)
            throws GeneralSecurityException {
        return SecretKeyFactory.getInstance(algorithm, provider);
    }
}
