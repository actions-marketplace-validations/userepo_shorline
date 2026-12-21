package org.harborline.sessions;

import java.security.SecureRandom;
import org.harborline.sessions.tools.X448;

/** This project's own X448, which is not BouncyCastle's. */
final class OwnClasses {
    void run(SecureRandom random, byte[] secret) {
        X448.generatePrivateKey(random, secret);
    }
}
