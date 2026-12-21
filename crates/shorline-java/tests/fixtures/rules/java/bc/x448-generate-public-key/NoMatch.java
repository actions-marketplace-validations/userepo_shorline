package org.harborline.sessions;

import org.harborline.sessions.tools.X448;

/** This project's own X448, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] key) {
        X448.generatePublicKey(secret, 0, key, 0);
    }
}
