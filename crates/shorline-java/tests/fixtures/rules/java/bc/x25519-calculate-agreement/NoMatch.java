package org.harborline.sessions;

import org.harborline.sessions.tools.X25519;

/** This project's own X25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] peer, byte[] shared) {
        X25519.calculateAgreement(secret, 0, peer, 0, shared, 0);
    }
}
