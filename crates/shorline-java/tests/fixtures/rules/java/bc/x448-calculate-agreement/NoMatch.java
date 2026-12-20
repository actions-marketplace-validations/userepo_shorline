package org.harborline.sessions;

import org.harborline.sessions.tools.X448;

/** This project's own X448, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] peer, byte[] shared) {
        X448.calculateAgreement(secret, 0, peer, 0, shared, 0);
    }
}
