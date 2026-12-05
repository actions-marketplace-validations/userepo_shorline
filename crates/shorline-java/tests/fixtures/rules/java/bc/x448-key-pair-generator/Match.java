package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.X448KeyPairGenerator;
import org.bouncycastle.crypto.params.X448KeyGenerationParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random) {
        X448KeyPairGenerator generator = new X448KeyPairGenerator();
        generator.init(new X448KeyGenerationParameters(random));
        return generator.generateKeyPair();
    }
}
