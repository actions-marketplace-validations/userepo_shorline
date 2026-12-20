package org.harborline.receipts;

import org.bouncycastle.math.ec.rfc8032.Ed25519;

/** Derives the public key. */
final class Receipts {
    void run(byte[] secret, byte[] key) {
        Ed25519.generatePublicKey(secret, 0, key, 0);
    }
}
