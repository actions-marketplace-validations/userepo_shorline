package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Checks a signature on the hash of a message. */
final class Receipts {
    boolean run(byte[] key, byte[] context, byte[] hash, byte[] out) {
        return Ed448.verifyPrehash(out, 0, key, 0, context, hash, 0);
    }
}
