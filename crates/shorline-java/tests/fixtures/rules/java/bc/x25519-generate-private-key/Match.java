package org.harborline.sessions;

import java.security.SecureRandom;
import org.bouncycastle.math.ec.rfc7748.X25519;

/** Makes a private key. */
final class Sessions {
    void run(SecureRandom random, byte[] secret) {
        X25519.generatePrivateKey(random, secret);
    }
}
