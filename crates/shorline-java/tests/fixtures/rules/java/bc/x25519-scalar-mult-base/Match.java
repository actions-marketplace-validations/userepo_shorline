package org.harborline.sessions;

import org.bouncycastle.math.ec.rfc7748.X25519;

/** Derives the public key. */
final class Sessions {
    void run(byte[] secret, byte[] key) {
        X25519.scalarMultBase(secret, 0, key, 0);
    }
}
