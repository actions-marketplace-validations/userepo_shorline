package org.harborline.receipts;

import org.harborline.receipts.tools.Ed448;

/** This project's own Ed448, which is not BouncyCastle's. */
final class OwnClasses {
    boolean run(byte[] key, byte[] context, byte[] message, byte[] out) {
        return Ed448.verify(out, 0, key, 0, context, message, 0, message.length);
    }
}
