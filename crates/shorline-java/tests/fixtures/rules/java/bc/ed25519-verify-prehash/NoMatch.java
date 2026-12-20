package org.harborline.receipts;

import org.harborline.receipts.tools.Ed25519;

/** This project's own Ed25519, which is not BouncyCastle's. */
final class OwnClasses {
    boolean run(byte[] key, byte[] context, byte[] hash, byte[] out) {
        return Ed25519.verifyPrehash(out, 0, key, 0, context, hash, 0);
    }
}
