package org.harborline.sessions;

import org.bouncycastle.math.ec.rfc7748.X448;

/** Derives the public key. */
final class Sessions {
    void run(byte[] secret, byte[] key) {
        X448.generatePublicKey(secret, 0, key, 0);
    }
}
