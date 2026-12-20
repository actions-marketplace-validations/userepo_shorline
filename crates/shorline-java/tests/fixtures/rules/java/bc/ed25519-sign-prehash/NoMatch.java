package org.harborline.receipts;

import org.harborline.receipts.tools.Ed25519;

/** This project's own Ed25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] context, byte[] hash, byte[] out) {
        Ed25519.signPrehash(secret, 0, context, hash, 0, out, 0);
    }
}
