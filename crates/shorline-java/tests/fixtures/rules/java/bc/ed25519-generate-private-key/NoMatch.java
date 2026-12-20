package org.harborline.receipts;

import java.security.SecureRandom;

import org.harborline.receipts.tools.Ed25519;

/** This project's own Ed25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(SecureRandom random, byte[] secret) {
        Ed25519.generatePrivateKey(random, secret);
    }
}
