package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed448;

/** Derives the public key. */
final class Receipts {
    void run(byte[] secret, byte[] key) {
        Ed448.generatePublicKey(secret, 0, key, 0);
    }
}
