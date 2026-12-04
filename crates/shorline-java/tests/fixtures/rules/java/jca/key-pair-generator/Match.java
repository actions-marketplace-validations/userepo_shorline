package org.harborline.identity;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;

/** Key pairs issued to devices over the years. */
final class DeviceKeys {
    KeyPair rsa() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    KeyPair ellipticCurve() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("EC").generateKeyPair();
    }

    KeyPair edwards() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }

    KeyPair forKeyAgreement() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("X25519").generateKeyPair();
    }

    KeyPair finiteField() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("DiffieHellman").generateKeyPair();
    }

    KeyPair oldDsa() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("DSA").generateKeyPair();
    }

    KeyPair postQuantum() throws GeneralSecurityException {
        return KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
    }
}
