package org.harborline.ledger;

import module java.base;

/** Seals ledger pages, with the JDK's classes from one module import. */
final class PageSeal {
    byte[] digest(byte[] page) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(page);
    }

    KeyPairGenerator signingKeys() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator;
    }

    Cipher oldArchive(byte[] key) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "DESede"));
        return cipher;
    }

    SSLContext uplink() throws GeneralSecurityException {
        return SSLContext.getInstance("TLSv1.3");
    }
}
