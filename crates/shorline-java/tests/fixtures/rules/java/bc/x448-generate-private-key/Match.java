package org.harborline.sessions;

import java.security.SecureRandom;
import org.bouncycastle.math.ec.rfc7748.X448;

/** Makes a private key. */
final class Sessions {
    void run(SecureRandom random, byte[] secret) {
        X448.generatePrivateKey(random, secret);
    }
}
