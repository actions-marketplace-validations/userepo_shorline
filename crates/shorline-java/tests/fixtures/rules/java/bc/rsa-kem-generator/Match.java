package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.kems.RSAKEMGenerator;

/** Encapsulating a session key with RSA. */
final class Uses {
    Object generator(DerivationFunction kdf, SecureRandom random) {
        return new RSAKEMGenerator(32, kdf, random);
    }
}
