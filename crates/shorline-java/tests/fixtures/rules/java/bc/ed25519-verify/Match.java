package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

/** Checks a signature. */
final class Receipts {
    boolean run(byte[] key, byte[] message, byte[] out) {
        return Ed25519.verify(out, 0, key, 0, message, 0, message.length);
    }
}
