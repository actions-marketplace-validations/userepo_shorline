package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Signs a message. */
final class Receipts {
    void run(byte[] secret, byte[] context, byte[] message, byte[] out) {
        Ed448.sign(secret, 0, context, message, 0, message.length, out, 0);
    }
}
