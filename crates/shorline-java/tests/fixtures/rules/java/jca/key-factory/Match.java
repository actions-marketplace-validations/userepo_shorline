package org.harborline.identity;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;

/** Loads stored public keys; the class is written out in full at each call. */
final class StoredKeys {
    PublicKey rsa(byte[] encoded) throws GeneralSecurityException {
        return java.security.KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(encoded));
    }

    PublicKey ellipticCurve(byte[] encoded) throws GeneralSecurityException {
        return java.security.KeyFactory
                .getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(encoded));
    }

    PublicKey edwards(byte[] encoded) throws GeneralSecurityException {
        return java.security.KeyFactory.getInstance("EdDSA")
                .generatePublic(new X509EncodedKeySpec(encoded));
    }
}
