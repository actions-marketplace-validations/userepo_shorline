package org.harborline.sessions;

import org.harborline.sessions.tools.X25519;

/** This project's own X25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(byte[] secret, byte[] key) {
        X25519.generatePublicKey(secret, 0, key, 0);
    }
}
