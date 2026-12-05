package org.harborline.identity;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.Ed448KeyPairGenerator;
import org.bouncycastle.crypto.params.Ed448KeyGenerationParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random) {
        Ed448KeyPairGenerator generator = new Ed448KeyPairGenerator();
        generator.init(new Ed448KeyGenerationParameters(random));
        return generator.generateKeyPair();
    }
}
