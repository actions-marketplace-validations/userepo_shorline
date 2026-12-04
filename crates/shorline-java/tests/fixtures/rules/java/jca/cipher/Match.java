package org.harborline.vault;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;

/** Every way this code base asks for a cipher. */
final class SealedBox {
    Cipher forRecords() throws GeneralSecurityException {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    Cipher forLegacyRecords() throws GeneralSecurityException {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }

    Cipher forOldArchives() throws GeneralSecurityException {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding", "SunJCE");
    }

    Cipher forKeyTransport() throws GeneralSecurityException {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    Cipher forOldKeyTransport() throws GeneralSecurityException {
        return Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }

    Cipher forStreams() throws GeneralSecurityException {
        return Cipher.getInstance("ChaCha20-Poly1305");
    }

    Cipher providerDefault() throws GeneralSecurityException {
        return Cipher.getInstance("AES");
    }

    Cipher fixedKeyLength() throws GeneralSecurityException {
        return Cipher.getInstance("AES_256/GCM/NoPadding");
    }

    Cipher unfamiliar() throws GeneralSecurityException {
        return Cipher.getInstance("Blowfish/CBC/PKCS5Padding");
    }

    Cipher chosenElsewhere(String transformation) throws GeneralSecurityException {
        return Cipher.getInstance(transformation);
    }
}
