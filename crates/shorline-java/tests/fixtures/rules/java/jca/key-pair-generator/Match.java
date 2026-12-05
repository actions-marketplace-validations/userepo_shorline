package org.harborline.identity;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;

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

    KeyPair onTheStandardCurve() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    KeyPair onANamedCurve() throws GeneralSecurityException {
        ECGenParameterSpec curve = new ECGenParameterSpec("NIST P-384");
        KeyPairGenerator generator;
        generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(curve, new SecureRandom());
        return generator.generateKeyPair();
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
