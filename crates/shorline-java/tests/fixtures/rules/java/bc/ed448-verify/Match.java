package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Checks a signature. */
final class Receipts {
    boolean run(byte[] key, byte[] context, byte[] message, byte[] out) {
        return Ed448.verify(out, 0, key, 0, context, message, 0, message.length);
    }
}
