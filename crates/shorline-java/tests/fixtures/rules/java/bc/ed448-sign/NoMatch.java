package org.harborline.receipts;

import org.harborline.receipts.tools.Ed448;

/** This project's own Ed448, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] context, byte[] message, byte[] out) {
        Ed448.sign(secret, 0, context, message, 0, message.length, out, 0);
    }
}
