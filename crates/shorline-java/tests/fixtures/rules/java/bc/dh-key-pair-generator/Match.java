package org.harborline.session;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.DHKeyPairGenerator;
import org.bouncycastle.crypto.params.DHKeyGenerationParameters;
import org.bouncycastle.crypto.params.DHParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random, DHParameters dhParameters) {
        DHKeyPairGenerator generator = new DHKeyPairGenerator();
        generator.init(new DHKeyGenerationParameters(random, dhParameters));
        return generator.generateKeyPair();
    }
}
