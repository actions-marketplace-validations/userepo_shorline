package org.harborline.receipts;

import org.harborline.receipts.tools.Ed25519;

/** This project's own Ed25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] message, byte[] out) {
        Ed25519.sign(secret, 0, message, 0, message.length, out, 0);
    }
}
