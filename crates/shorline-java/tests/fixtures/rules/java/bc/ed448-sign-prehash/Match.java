package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Signs the hash of a message. */
final class Receipts {
    void run(byte[] secret, byte[] context, byte[] hash, byte[] out) {
        Ed448.signPrehash(secret, 0, context, hash, 0, out, 0);
    }
}
