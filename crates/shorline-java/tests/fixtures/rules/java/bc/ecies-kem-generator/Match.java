package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.DerivationFunction;
import org.bouncycastle.crypto.kems.ECIESKEMGenerator;

/** Encapsulating a session key with ECIES. */
final class Uses {
    Object generator(DerivationFunction kdf, SecureRandom random) {
        return new ECIESKEMGenerator(32, kdf, random);
    }
}
