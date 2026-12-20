package org.harborline.receipts;

import org.harborline.receipts.tools.Ed448;

/** This project's own Ed448, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] key) {
        Ed448.generatePublicKey(secret, 0, key, 0);
    }
}
