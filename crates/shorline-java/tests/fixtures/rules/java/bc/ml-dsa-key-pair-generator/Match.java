package org.harborline.identity;

import java.security.SecureRandom;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;

/** Key pairs for this service. */
final class KeyPairs {
    AsymmetricCipherKeyPair keys(SecureRandom random) {
        MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
        generator.init(new MLDSAKeyGenerationParameters(random, MLDSAParameters.ml_dsa_65));
        return generator.generateKeyPair();
    }

    Object olderLibrary() {
        return new org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator();
    }
}
