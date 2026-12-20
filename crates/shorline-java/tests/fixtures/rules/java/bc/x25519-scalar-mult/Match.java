package org.harborline.sessions;

import org.bouncycastle.math.ec.rfc7748.X25519;

/** Agrees on a secret, with no check of the result. */
final class Sessions {
    void run(byte[] secret, byte[] peer, byte[] shared) {
        X25519.scalarMult(secret, 0, peer, 0, shared, 0);
    }
}
