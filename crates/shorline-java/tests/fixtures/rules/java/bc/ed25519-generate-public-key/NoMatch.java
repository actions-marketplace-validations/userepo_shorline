package org.harborline.receipts;

import org.harborline.receipts.tools.Ed25519;

/** This project's own Ed25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] key) {
        Ed25519.generatePublicKey(secret, 0, key, 0);
    }
}
