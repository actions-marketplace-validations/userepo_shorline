package org.harborline.registry;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.DSAKeyPairGenerator;
import org.bouncycastle.crypto.params.DSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.DSAParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random, DSAParameters dsaParameters) {
        DSAKeyPairGenerator generator = new DSAKeyPairGenerator();
        generator.init(new DSAKeyGenerationParameters(random, dsaParameters));
        return generator.generateKeyPair();
    }
}
