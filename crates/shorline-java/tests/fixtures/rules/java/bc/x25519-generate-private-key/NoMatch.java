package org.harborline.sessions;

import java.security.SecureRandom;
import org.harborline.sessions.tools.X25519;

/** This project's own X25519, which is not BouncyCastle's. */
final class OwnClasses {
    void run(SecureRandom random, byte[] secret) {
        X25519.generatePrivateKey(random, secret);
    }
}
