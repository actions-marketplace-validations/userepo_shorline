package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

/** Signs a message. */
final class Receipts {
    void run(byte[] secret, byte[] message, byte[] out) {
        Ed25519.sign(secret, 0, message, 0, message.length, out, 0);
    }
}
