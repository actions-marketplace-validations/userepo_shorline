package org.harborline.sessions;

import org.bouncycastle.math.ec.rfc7748.X448;

/** Agrees on a secret. */
final class Sessions {
    void run(byte[] secret, byte[] peer, byte[] shared) {
        X448.calculateAgreement(secret, 0, peer, 0, shared, 0);
    }
}
